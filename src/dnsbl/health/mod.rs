//! Whether the configured DNS blocklists still work.
//!
//! A list that is shut down and answers every query with a listing refuses all
//! mail, and one that stops answering screens nothing. Each zone is probed
//! with the test entries of RFC 5782 section 5, and one that fails is paused:
//! the screens do not query it until it passes again. The state is kept in
//! `<data_dir>/dnsbl-health.json`, so a restart keeps a paused zone paused.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Config;

mod paused;
mod probe;

pub(crate) use paused::Paused;
#[cfg(test)]
pub(crate) use probe::probe;
pub(crate) use probe::{Answer, Probe, probe_all};

/// The file of the data directory that holds the state.
const STATE_FILE: &str = "dnsbl-health.json";

/// Largest state file accepted.
const MAX_STATE_BYTES: u64 = 1024 * 1024;

/// Most zones probed, so a period never turns into a flood of lookups.
const MAX_TARGETS: usize = 64;

/// Failed probes in a row after which a zone is paused.
const PAUSE_AFTER: u32 = 3;

/// Good probes in a row after which a paused zone comes back.
const RESUME_AFTER: u32 = 2;

/// Which test entries a zone publishes, and so which screens it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Test {
	/// A list of client addresses.
	Ip,
	/// A list of names: sender domains or URL hosts.
	Name,
}

impl Test {
	pub(crate) fn as_str(self) -> &'static str {
		match self {
			Test::Ip => "ip",
			Test::Name => "name",
		}
	}
}

/// What a probe says about a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
	/// Both test entries answered as they must.
	Ok,
	/// The entry no list may publish is listed.
	ListsEverything,
	/// The entry every list publishes is not listed.
	NotListing,
	/// The list answered with its error range: it refuses this resolver.
	Refused,
	/// A timeout or a failed lookup.
	Unreachable,
}

impl Verdict {
	pub(crate) fn as_str(self) -> &'static str {
		match self {
			Verdict::Ok => "ok",
			Verdict::ListsEverything => "lists_everything",
			Verdict::NotListing => "not_listing",
			Verdict::Refused => "refused",
			Verdict::Unreachable => "unreachable",
		}
	}

	/// Whether the zone gave nothing to judge it by, which is what a broken
	/// resolver looks like.
	fn says_nothing(self) -> bool {
		matches!(
			self,
			Verdict::NotListing | Verdict::Refused | Verdict::Unreachable
		)
	}
}

/// One zone to probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
	/// The zone as it is queried, lowercase and without the final dot.
	pub(crate) zone: String,
	pub(crate) test: Test,
}

/// What is remembered of one zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Zone {
	pub(crate) zone: String,
	pub(crate) test: Test,
	pub(crate) state: Verdict,
	/// Failed probes in a row that count towards a pause.
	pub(crate) failures: u32,
	/// Good probes in a row since the zone was paused.
	pub(crate) recoveries: u32,
	pub(crate) paused: bool,
	pub(crate) checked_at: u64,
}

/// The state kept between probes and restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
	/// Every zone failed in the last round, so none was paused for it.
	#[serde(default)]
	pub(crate) resolver_suspected: bool,
	#[serde(default)]
	pub(crate) zones: Vec<Zone>,
}

/// A zone that was paused or came back in a round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Change {
	pub(crate) zone: String,
	pub(crate) test: Test,
	pub(crate) state: Verdict,
	pub(crate) paused: bool,
}

impl State {
	/// Forget the zones that are no longer probed and, when zones are not to
	/// be paused, every pause.
	pub(crate) fn restrict(&mut self, targets: &[Target], pause: bool) {
		self.zones.retain(|zone| {
			targets
				.iter()
				.any(|target| target.zone == zone.zone && target.test == zone.test)
		});
		if !pause {
			for zone in &mut self.zones {
				zone.paused = false;
			}
		}
	}

	/// The zones the screens must leave out.
	pub(crate) fn paused(&self) -> HashSet<(Test, String)> {
		self.zones
			.iter()
			.filter(|zone| zone.paused)
			.map(|zone| (zone.test, zone.zone.clone()))
			.collect()
	}

	/// Take in one round, the verdict of every probed zone, and say which
	/// zones changed between paused and not.
	pub(crate) fn apply(
		&mut self,
		round: &[(Target, Verdict)],
		pause: bool,
		now: u64,
	) -> Vec<Change> {
		let targets: Vec<Target> = round.iter().map(|(target, _)| target.clone()).collect();
		self.restrict(&targets, pause);
		// A single zone is every zone: its silence cannot be told from that
		// of the resolver.
		self.resolver_suspected =
			!round.is_empty() && round.iter().all(|(_, verdict)| verdict.says_nothing());
		let suspected = self.resolver_suspected;
		let mut changes = Vec::new();
		for (target, verdict) in round {
			let verdict = *verdict;
			let index = self
				.zones
				.iter()
				.position(|zone| zone.zone == target.zone && zone.test == target.test)
				.unwrap_or_else(|| {
					self.zones.push(Zone {
						zone: target.zone.clone(),
						test: target.test,
						state: verdict,
						failures: 0,
						recoveries: 0,
						paused: false,
						checked_at: now,
					});
					self.zones.len() - 1
				});
			let zone = &mut self.zones[index];
			zone.state = verdict;
			zone.checked_at = now;
			let was_paused = zone.paused;
			if verdict == Verdict::Ok {
				zone.failures = 0;
				if zone.paused {
					zone.recoveries = zone.recoveries.saturating_add(1);
					zone.paused = zone.recoveries < RESUME_AFTER;
				}
			} else {
				zone.recoveries = 0;
				// A round that says nothing about any zone breaks the row, as
				// it cannot be counted against this one.
				if suspected {
					zone.failures = 0;
				} else {
					zone.failures = match verdict {
						Verdict::ListsEverything => PAUSE_AFTER,
						Verdict::NotListing | Verdict::Refused => zone.failures.saturating_add(1),
						Verdict::Ok | Verdict::Unreachable => 0,
					};
					zone.paused |= pause && zone.failures >= PAUSE_AFTER;
				}
			}
			if zone.paused != was_paused {
				changes.push(Change {
					zone: zone.zone.clone(),
					test: zone.test,
					state: verdict,
					paused: zone.paused,
				});
			}
		}
		changes
	}
}

/// A zone as it is compared: lowercase, without the final dot.
fn normalize(zone: &str) -> String {
	zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Every configured zone once per kind of test, those of `skip_zones`
/// included.
pub(crate) fn configured(config: &Config) -> Vec<Target> {
	let own = if config.own_ip_blocklist.enabled {
		config.own_ip_blocklist_zones()
	} else {
		Vec::new()
	};
	let addresses = config.dnsbl_zones.iter().chain(&own);
	let names = config
		.dnsbl_domain_zones
		.iter()
		.chain(&config.dnsbl_url_zones);
	let mut seen = HashSet::new();
	addresses
		.map(|zone| (Test::Ip, zone))
		.chain(names.map(|zone| (Test::Name, zone)))
		.map(|(test, zone)| Target {
			zone: normalize(zone),
			test,
		})
		.filter(|target| !target.zone.is_empty())
		.filter(|target| seen.insert((target.test, target.zone.clone())))
		.collect()
}

/// The zones the periodic probe asks about.
pub(crate) fn probed(config: &Config) -> Vec<Target> {
	let mut targets = configured(config);
	targets.retain(|target| !config.dnsbl_health.skips(&target.zone));
	targets.truncate(MAX_TARGETS);
	targets
}

pub(crate) fn path(data_dir: &Path) -> PathBuf {
	data_dir.join(STATE_FILE)
}

/// Read the state; `None` when no probe has saved one. The error names the
/// file and never its content, which holds the zones in full.
pub(crate) fn load(data_dir: &Path) -> Result<Option<State>, String> {
	let path = path(data_dir);
	let file = match std::fs::File::open(&path) {
		Ok(file) => file,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(format!("{}: {error}", path.display())),
	};
	let mut bytes = Vec::new();
	file.take(MAX_STATE_BYTES + 1)
		.read_to_end(&mut bytes)
		.map_err(|error| format!("{}: {error}", path.display()))?;
	if bytes.len() as u64 > MAX_STATE_BYTES {
		return Err(format!("{} is too large", path.display()));
	}
	serde_json::from_slice(&bytes)
		.map(Some)
		.map_err(|_| format!("{} does not parse", path.display()))
}

pub(crate) fn save(data_dir: &Path, state: &State) -> std::io::Result<()> {
	let bytes = serde_json::to_vec_pretty(state).map_err(std::io::Error::other)?;
	crate::storage::write_secret(&path(data_dir), &bytes)
}

#[cfg(test)]
mod tests;

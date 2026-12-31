//! Refreshing the epistle label of the records epistle owns, once per
//! version.
//!
//! A record is epistle's because the record is epistle's, whatever its text
//! says now: it is in the zone's ledger, or it is one of the records the
//! configuration wants published there. Such a record gets the running label
//! (see [`crate::dns::provider::record_description`]) at the first tick after
//! an upgrade, and a text someone wrote on it is replaced then. A record whose
//! comment is an epistle label (see [`crate::dns::provider::is_own_label`]) is
//! epistle's too, listed or not, and is brought up to date. No other record of
//! the zone is touched.
//!
//! Each zone is refreshed under its zone lock, the one publishing and key
//! rotation write under. The ledger lock is not needed: the pass only reads
//! the ledgers, which are replaced whole.
//!
//! The version each zone was last refreshed for is kept in one marker file
//! next to the ledgers. A zone whose pass failed keeps its old version, so
//! the next tick tries it again. A provider that answers that it cannot
//! refresh labels is not a failure: the zone is marked for the version, with
//! one line in the log. The marker name has an `@`, which a zone
//! name cannot have, so [`store::zones`] never reads it as a ledger.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::Config;
use crate::dns::names::canonical_name;
use crate::dns::provider::{
	DnsProvider, DnsRecord, ProviderError, RECORD_CHANGED, record_description,
};
use crate::dns::reconcile::store;
use crate::dns::records::PublishRecord;

/// The marker file: zone name to the version its labels were refreshed for.
const MARKS_FILE: &str = "relabel@marks.json";

/// The version each zone was last refreshed for.
pub type Marks = BTreeMap<String, String>;

fn marks_path(data_dir: &Path) -> PathBuf {
	store::dir(data_dir).join(MARKS_FILE)
}

/// The marks on disk. A marker that cannot be read counts as empty: every
/// zone is refreshed again, and the file is written again at the next success.
pub fn load_marks(data_dir: &Path) -> Marks {
	std::fs::read_to_string(marks_path(data_dir))
		.ok()
		.and_then(|text| serde_json::from_str(&text).ok())
		.unwrap_or_default()
}

/// Store `marks` through the same write the ledgers use.
pub fn store_marks(data_dir: &Path, marks: &Marks) -> Result<(), String> {
	store::create_private_dir(&store::dir(data_dir))?;
	let path = marks_path(data_dir);
	let text = serde_json::to_string_pretty(marks)
		.map_err(|error| format!("cannot encode the label marks: {error}"))?;
	crate::storage::write_secret(&path, text.as_bytes())
		.map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// The zones, of `zones`, whose labels were not refreshed for `version`.
pub fn due(marks: &Marks, zones: &[String], version: &str) -> Vec<String> {
	zones
		.iter()
		.filter(|zone| marks.get(*zone).map(String::as_str) != Some(version))
		.cloned()
		.collect()
}

/// Every zone the pass looks at: the zones with a ledger and the zones the
/// configuration publishes to, each once, sorted. Two hosted domains of one
/// zone are one zone here, so the zone is asked once; names that differ only
/// in case are the same zone, and the spelling of the ledger is kept.
pub fn zones_of(ledger_zones: &[String], desired: &[PublishRecord]) -> Vec<String> {
	let mut zones: BTreeMap<String, String> = BTreeMap::new();
	let named = ledger_zones
		.iter()
		.cloned()
		.chain(desired.iter().map(|record| record.zone.clone()));
	for zone in named {
		zones.entry(zone.to_ascii_lowercase()).or_insert(zone);
	}
	zones.into_values().collect()
}

/// What epistle owns in `zone`: the records of its ledger, and the records
/// the configuration wants there. A record matches an owned one by name,
/// type and value, which is the provider's test as well.
pub fn owned_in(zone: &str, ledger: &[DnsRecord], desired: &[PublishRecord]) -> Vec<DnsRecord> {
	let mut owned: Vec<DnsRecord> = ledger.to_vec();
	owned.extend(
		desired
			.iter()
			.filter(|record| record.zone.eq_ignore_ascii_case(zone))
			.map(|record| record.record.clone()),
	);
	owned
}

/// `desired` with every hosted name replaced by the zone that holds it, found
/// the way publishing finds it, and the names whose zone could not be found,
/// which are left out. A name no `[dns]` entry writes is left out too.
async fn by_zone(
	config: &Config,
	desired: &[PublishRecord],
	provider: &dyn DnsProvider,
	timeout: Duration,
) -> (Vec<PublishRecord>, Vec<String>) {
	let mut resolved: BTreeMap<String, Option<String>> = BTreeMap::new();
	let mut records = Vec::new();
	for needed in desired {
		let name = canonical_name(&needed.zone);
		if !config.dns.publishes(&name) {
			continue;
		}
		if !resolved.contains_key(&name) {
			let found =
				tokio::time::timeout(timeout, crate::dns::zone::resolve(provider, &name)).await;
			let zone = match found {
				Ok(Ok(zone)) => Some(canonical_name(&zone)),
				Ok(Err(error)) => {
					tracing::warn!(%name, %error, "dns labels: the zone of the name cannot be found");
					None
				}
				Err(_) => {
					tracing::warn!(%name, "dns labels: no answer while finding the zone of the name");
					None
				}
			};
			resolved.insert(name.clone(), zone);
		}
		if let Some(Some(zone)) = resolved.get(&name) {
			records.push(PublishRecord {
				zone: zone.clone(),
				record: needed.record.clone(),
			});
		}
	}
	let unresolved = resolved
		.into_iter()
		.filter_map(|(name, zone)| zone.is_none().then_some(name))
		.collect();
	(records, unresolved)
}

/// Ask the provider to refresh the labels of `zone`, and return how many
/// records it wrote, or `None` when the provider does not refresh labels. The
/// answer is bounded by `timeout`. An error of `None` is a record that changed
/// under the provider: the zone stays due, and there is nothing to log.
async fn relabel_zone(
	data_dir: &Path,
	zone: &str,
	desired: &[PublishRecord],
	provider: &dyn DnsProvider,
	timeout: Duration,
) -> Result<Option<usize>, Option<String>> {
	let ledger = store::load(data_dir, zone)?;
	let owned = owned_in(zone, &ledger.records(), desired);
	match tokio::time::timeout(timeout, provider.relabel(zone, &owned)).await {
		Ok(Ok(written)) => Ok(Some(written)),
		Ok(Err(ProviderError::Unsupported)) => Ok(None),
		Ok(Err(ProviderError::Remote(reason))) if reason == RECORD_CHANGED => Err(None),
		Ok(Err(error)) => Err(Some(error.to_string())),
		Err(_) => Err(Some(format!("no answer within {}s", timeout.as_secs()))),
	}
}

/// The label pass of one tick: every zone whose labels are not refreshed for
/// the running version is asked to refresh them, under that zone's lock and
/// for at most `timeout`. A zone that fails is logged and keeps its old
/// version, so the next tick tries it again; so does a zone whose lock is not
/// free within `timeout`. Nothing here fails the tick.
pub async fn run(config: &Config, provider: &dyn DnsProvider, timeout: Duration) {
	let version = record_description();
	let mut marks = load_marks(&config.data_dir);
	let desired = match crate::dns::desired::from_config(config) {
		Ok(desired) => desired,
		Err(errors) => {
			tracing::warn!(
				reason = %errors.join("; "),
				"dns labels not refreshed: the records the configuration needs cannot be computed"
			);
			return;
		}
	};
	if let Some(reason) = desired.incomplete() {
		tracing::warn!(
			%reason,
			"dns labels not refreshed: the records the configuration needs are incomplete"
		);
		return;
	}
	let ledger_zones = match store::zones(&config.data_dir) {
		Ok(zones) => zones,
		Err(error) => {
			tracing::warn!(%error, "dns labels: the ledgers cannot be listed");
			Vec::new()
		}
	};
	let (records, unresolved) = by_zone(config, &desired.records, provider, timeout).await;
	let zones = zones_of(&ledger_zones, &records);
	for zone in due(&marks, &zones, &version) {
		let lock = crate::dns::zone_lock::lock(&zone);
		let Ok(_held) = tokio::time::timeout(timeout, lock).await else {
			tracing::debug!(%zone, "dns labels: the zone is being written; the next run tries again");
			continue;
		};
		match relabel_zone(&config.data_dir, &zone, &records, provider, timeout).await {
			Ok(written) => {
				match written {
					Some(0) => {}
					Some(written) => tracing::info!(%zone, written, "dns labels refreshed"),
					None => tracing::info!(
						%zone,
						"dns labels are not refreshed by this provider; a record gets the running label when epistle next writes it"
					),
				}
				// A name whose zone was not found may belong to this one,
				// and its records were not asked for.
				if unresolved
					.iter()
					.any(|name| *name == zone || name.ends_with(&format!(".{zone}")))
				{
					continue;
				}
				marks.insert(zone, version.clone());
				if let Err(error) = store_marks(&config.data_dir, &marks) {
					tracing::warn!(%error, "dns labels: the marker cannot be written; the zone is refreshed again next tick");
				}
			}
			Err(None) => {}
			Err(Some(error)) => {
				tracing::warn!(%zone, %error, "dns labels not refreshed; the next run tries again");
			}
		}
	}
}

#[cfg(test)]
mod tests;

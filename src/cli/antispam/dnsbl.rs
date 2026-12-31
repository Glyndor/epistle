//! `epistle antispam dnsbl test`: probe the configured DNS blocklists now and
//! print what each test entry answered. Lists are named by their public label
//! only, and nothing is paused or saved.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use serde_json::{Value, json};

use crate::cli::resource::ResourceError;
use crate::config::Config;
use crate::dnsbl::health::{self, Answer, Probe, Target};
use crate::dnsbl::public_label;
use crate::spf::{DnsLookup, SystemDns};

/// What `epistle antispam dnsbl` does.
#[derive(Debug, Subcommand)]
pub enum DnsblAction {
	/// Probe the lists with their test entries and print the answers.
	Test {
		/// Only this list, by its full zone or its public label.
		zone: Option<String>,
	},
}

pub(super) fn execute(
	path: &Path,
	action: DnsblAction,
	json: bool,
	out: &mut impl Write,
) -> Result<ExitCode, ResourceError> {
	let DnsblAction::Test { zone } = action;
	let config = Config::load(path).map_err(|e| ResourceError::Failure(e.to_string()))?;
	let targets = select(&config, zone.as_deref())?;
	let probes = if targets.is_empty() {
		Vec::new()
	} else {
		let resolver = SystemDns::uncached_from_system()
			.map_err(|e| ResourceError::Failure(format!("no system resolver: {e}")))?;
		tokio::runtime::Builder::new_current_thread()
			.enable_all()
			.build()
			.map_err(|e| ResourceError::Failure(format!("cannot start async runtime: {e}")))?
			.block_on(run(targets, &resolver))
	};
	let written = if json {
		writeln!(out, "{}", to_json(&config, &probes))
	} else {
		write_text(&config, &probes, out)
	};
	written.map_err(|e| ResourceError::Failure(e.to_string()))?;
	Ok(ExitCode::SUCCESS)
}

/// The configured lists `wanted` names, or all of them.
fn select(config: &Config, wanted: Option<&str>) -> Result<Vec<Target>, ResourceError> {
	let mut targets = health::configured(config);
	if let Some(wanted) = wanted {
		let wanted = wanted.trim_end_matches('.').to_ascii_lowercase();
		targets.retain(|target| target.zone == wanted || public_label(&target.zone) == wanted);
		// The argument can hold a key, so it is not repeated.
		if targets.is_empty() {
			return Err(ResourceError::refused(
				"no configured DNS blocklist has that name",
			));
		}
	}
	Ok(targets)
}

async fn run(targets: Vec<Target>, dns: &dyn DnsLookup) -> Vec<(Target, Probe)> {
	let probes = health::probe_all(&targets, dns).await;
	targets.into_iter().zip(probes).collect()
}

/// The addresses an entry answered, or `None` when the lookup failed.
fn addresses(answer: &Answer) -> Option<Vec<String>> {
	answer
		.addresses
		.as_ref()
		.ok()
		.map(|addresses| addresses.iter().map(ToString::to_string).collect())
}

fn to_json(config: &Config, probes: &[(Target, Probe)]) -> Value {
	let entry = |answer: &Answer| json!({ "name": answer.entry, "answers": addresses(answer) });
	let probes: Vec<Value> = probes
		.iter()
		.map(|(target, probe)| {
			json!({
				"zone": public_label(&target.zone),
				"list": target.test.as_str(),
				"state": probe.verdict.as_str(),
				"skipped": config.dnsbl_health.skips(&target.zone),
				"must_be_listed": entry(&probe.listed),
				"must_not_be_listed": entry(&probe.unlisted),
			})
		})
		.collect();
	json!({ "probes": probes })
}

fn write_text(
	config: &Config,
	probes: &[(Target, Probe)],
	out: &mut impl Write,
) -> std::io::Result<()> {
	if probes.is_empty() {
		return writeln!(out, "no DNS blocklist is configured");
	}
	for (target, probe) in probes {
		let skipped = if config.dnsbl_health.skips(&target.zone) {
			" (skipped by the periodic probe)"
		} else {
			""
		};
		writeln!(
			out,
			"{} ({}): {}{skipped}",
			public_label(&target.zone),
			target.test.as_str(),
			probe.verdict.as_str()
		)?;
		for answer in [&probe.listed, &probe.unlisted] {
			let said = match addresses(answer) {
				None => "no answer".to_string(),
				Some(found) if found.is_empty() => "not listed".to_string(),
				Some(found) => found.join(", "),
			};
			writeln!(out, "  {}: {said}", answer.entry)?;
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::dnsbl::health::{Test, Verdict};

	const KEYED: &str = "secretkey.zen.dq.spamhaus.net";

	fn config() -> Config {
		let body = format!(
			"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
			 dnsbl_zones = [\"{KEYED}\"]\n"
		);
		toml::from_str(&body).expect("parses")
	}

	fn probes() -> Vec<(Target, Probe)> {
		let answer = |entry| Answer {
			entry,
			addresses: Ok(vec!["127.0.0.2".parse().expect("ip")]),
		};
		vec![(
			Target {
				zone: KEYED.into(),
				test: Test::Ip,
			},
			Probe {
				listed: answer("127.0.0.2"),
				unlisted: answer("127.0.0.1"),
				verdict: Verdict::ListsEverything,
			},
		)]
	}

	#[test]
	fn neither_output_prints_the_key_of_a_zone() {
		let mut text = Vec::new();
		write_text(&config(), &probes(), &mut text).expect("write");
		let text = String::from_utf8(text).expect("UTF-8");
		let json = to_json(&config(), &probes()).to_string();
		for output in [text, json] {
			assert!(output.contains("spamhaus.net"), "{output}");
			assert!(output.contains("lists_everything"), "{output}");
			assert!(!output.contains("secretkey"), "{output}");
		}
	}

	#[test]
	fn a_list_is_chosen_by_its_public_label_and_an_unknown_name_is_not_repeated() {
		assert_eq!(
			select(&config(), Some("spamhaus.net"))
				.map(|t| t.len())
				.ok(),
			Some(1)
		);
		let error = select(&config(), Some("otherkey.example")).expect_err("refused");
		assert!(!error.to_string().contains("otherkey"), "{error}");
	}
}

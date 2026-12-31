//! `[dnsbl_health]`: the periodic test of the configured DNS blocklists.

use serde::Deserialize;

use super::ConfigError;

/// Default interval between probes of the blocklists.
const DEFAULT_PERIOD_SECS: u64 = 3_600;

/// Shortest interval accepted between probes.
const MIN_PERIOD_SECS: u64 = 300;

/// Most zones `skip_zones` may name.
const MAX_SKIPPED: usize = 64;

/// Configuration of the periodic test of the DNS blocklists.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct DnsblHealth {
	/// Whether the periodic probe runs.
	pub enabled: bool,
	/// Whether a zone that fails its probes stops being queried. With `false`
	/// the probe only reports.
	pub pause: bool,
	/// Seconds between probes.
	pub period_secs: u64,
	/// Zones left out of the periodic probe, because they do not publish the
	/// test entries.
	pub skip_zones: Vec<String>,
}

impl Default for DnsblHealth {
	fn default() -> Self {
		Self {
			enabled: true,
			pause: true,
			period_secs: DEFAULT_PERIOD_SECS,
			skip_zones: Vec::new(),
		}
	}
}

impl DnsblHealth {
	/// Whether `zone` is left out of the periodic probe.
	pub(crate) fn skips(&self, zone: &str) -> bool {
		let zone = zone.trim_end_matches('.');
		self.skip_zones.iter().any(|skipped| {
			skipped
				.trim()
				.trim_end_matches('.')
				.eq_ignore_ascii_case(zone)
		})
	}

	/// Check the section. A zone can carry a key, so no message repeats one.
	pub(crate) fn validate(&self) -> Result<(), ConfigError> {
		if self.period_secs < MIN_PERIOD_SECS {
			return Err(ConfigError::Invalid(format!(
				"[dnsbl_health] period_secs must be at least {MIN_PERIOD_SECS} seconds"
			)));
		}
		if self.skip_zones.len() > MAX_SKIPPED {
			return Err(ConfigError::Invalid(format!(
				"[dnsbl_health] skip_zones holds at most {MAX_SKIPPED} zones"
			)));
		}
		for zone in &self.skip_zones {
			let trimmed = zone.trim();
			if trimmed.is_empty()
				|| super::validate_dns_name("dnsbl_health skip_zones", trimmed).is_err()
			{
				return Err(ConfigError::Invalid(
					"[dnsbl_health] skip_zones holds an entry that is not a DNS name".into(),
				));
			}
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn the_probe_is_on_by_default_and_pauses() {
		let section: DnsblHealth = toml::from_str("").expect("parses");
		assert!(section.enabled);
		assert!(section.pause);
		assert_eq!(section.period_secs, 3_600);
		assert!(section.skip_zones.is_empty());
		assert!(section.validate().is_ok());
	}

	#[test]
	fn a_period_under_the_minimum_is_refused() {
		let section: DnsblHealth = toml::from_str("period_secs = 299").expect("parses");
		assert!(section.validate().is_err());
		let section: DnsblHealth = toml::from_str("period_secs = 300").expect("parses");
		assert!(section.validate().is_ok());
	}

	#[test]
	fn a_skipped_zone_is_matched_whatever_its_case_and_a_bad_one_is_not_repeated() {
		let section: DnsblHealth =
			toml::from_str("skip_zones = [\"BL.example.\"]").expect("parses");
		assert!(section.skips("bl.example"));
		assert!(!section.skips("other.example"));
		let section: DnsblHealth =
			toml::from_str("skip_zones = [\"secretkey zone\"]").expect("parses");
		let error = section.validate().expect_err("refused").to_string();
		assert!(!error.contains("secretkey"), "{error}");
	}
}

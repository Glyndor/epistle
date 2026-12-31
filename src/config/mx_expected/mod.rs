//! `mx_expected`: the exchangers in front of the server, per domain.

use std::collections::HashSet;

use super::{Config, ConfigError, validate_dns_name};

impl Config {
	/// The exchangers the MX of `domain` names instead of the hostname. Empty
	/// when `mx_expected` has no entry for it.
	pub fn mx_expected_for(&self, domain: &str) -> &[String] {
		self.mx_expected
			.iter()
			.find(|(name, _)| name.eq_ignore_ascii_case(domain))
			.map_or(&[][..], |(_, hosts)| hosts.as_slice())
	}

	/// Every domain and every exchanger of `mx_expected` is a DNS name, and a
	/// domain is listed once. A domain that is not hosted is left alone, like
	/// the other per-domain tables: the domain state file may host it later.
	pub(crate) fn validate_mx_expected(&self) -> Result<(), ConfigError> {
		let mut entries: Vec<(&String, &Vec<String>)> = self.mx_expected.iter().collect();
		entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
		let mut seen = HashSet::new();
		for (domain, hosts) in entries {
			validate_dns_name("mx_expected domain", domain)?;
			if !seen.insert(domain.to_ascii_lowercase()) {
				return Err(ConfigError::Invalid(format!(
					"duplicate mx_expected entry \"{domain}\""
				)));
			}
			for host in hosts {
				validate_dns_name("mx_expected exchanger", host)?;
			}
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests;

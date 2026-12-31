//! The `[wkd]` section: whether others find the OpenPGP keys of the accounts
//! through Web Key Directory, and for which domains. Off by default.

use serde::Deserialize;

use super::{Config, ConfigError};

/// The `[wkd]` section.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Wkd {
	/// Publish the OpenPGP keys of the accounts (default: false).
	pub enabled: bool,
	/// The hosted domains they are published for. Absent is every one.
	pub domains: Option<Vec<String>>,
}

impl Config {
	/// The domains keys are published for: the hosted domains that are on and
	/// that `[wkd]` takes, none when it is off.
	pub fn wkd_domains(&self) -> Vec<String> {
		if !self.wkd.enabled {
			return Vec::new();
		}
		let mut domains = self.enabled_domains();
		if let Some(listed) = &self.wkd.domains {
			domains.retain(|domain| listed.iter().any(|one| one.eq_ignore_ascii_case(domain)));
		}
		domains
	}

	/// The checks of `[wkd]`: every domain listed is a hosted one. A domain
	/// that is switched off is accepted, since it is still hosted.
	pub(super) fn validate_wkd(&self) -> Result<(), ConfigError> {
		for listed in self.wkd.domains.iter().flatten() {
			if !self
				.domains
				.iter()
				.any(|domain| domain.eq_ignore_ascii_case(listed))
			{
				return Err(ConfigError::Invalid(format!(
					"[wkd] domain \"{listed}\" is not a configured domain"
				)));
			}
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use crate::config::Config;

	fn parse(extra: &str) -> Config {
		toml::from_str(&format!(
			"hostname = \"mail.example.org\"\ndata_dir = \"/tmp/epistle\"\n\
			 domains = [\"example.org\", \"example.net\"]\n{extra}"
		))
		.expect("parse")
	}

	#[test]
	fn nothing_is_published_unless_switched_on() {
		assert!(parse("").wkd_domains().is_empty());
		assert!(
			parse("[wkd]\ndomains = [\"example.org\"]\n")
				.wkd_domains()
				.is_empty()
		);
		assert_eq!(
			parse("[wkd]\nenabled = true\n").wkd_domains(),
			["example.org", "example.net"]
		);
	}

	#[test]
	fn a_listed_domain_narrows_and_has_to_be_hosted() {
		let config = parse("[wkd]\nenabled = true\ndomains = [\"EXAMPLE.net\"]\n");
		config.validate_wkd().expect("valid");
		assert_eq!(config.wkd_domains(), ["example.net"]);
		assert!(
			parse("[wkd]\nenabled = true\ndomains = [\"other.example\"]\n")
				.validate_wkd()
				.is_err()
		);
	}
}

//! `[updates]`: the daily look for a newer release of the server.

use serde::Deserialize;

/// Where the release workflow publishes the signed release index.
pub const DEFAULT_URL: &str =
	"https://github.com/Glyndor/epistle/releases/latest/download/releases.json";

/// The `[updates]` table. Absent, the server checks once a day.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
	/// Whether the server asks once a day if a newer release exists.
	pub check: bool,
	/// The release index to read, for a mirror. Its detached signature is
	/// read from the same address with `.sig` appended to the path.
	pub url: String,
}

impl Default for Updates {
	fn default() -> Self {
		Updates {
			check: true,
			url: DEFAULT_URL.to_string(),
		}
	}
}

impl Updates {
	/// The index is fetched over HTTPS from a public address, with no
	/// credentials in the URL.
	pub(crate) fn validate(&self) -> Result<(), String> {
		let parsed = url::Url::parse(&self.url)
			.map_err(|error| format!("[updates] url is not a URL: {error}"))?;
		if parsed.scheme() != "https" || parsed.host_str().is_none() {
			return Err("[updates] url must be an https URL".to_string());
		}
		if !parsed.username().is_empty() || parsed.password().is_some() {
			return Err("[updates] url must not carry credentials".to_string());
		}
		if crate::webhook::destination::private_address(&self.url).is_some() {
			return Err("[updates] url must name a public address".to_string());
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests;

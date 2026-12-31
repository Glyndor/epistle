//! Wire types for the subset of the Namecheap XML API we read, plus the
//! bounded body read that protects against an oversize response.

use quick_xml::de::from_str;
use serde::Deserialize;

use super::MAX_BODY;
use crate::dns::provider::{DnsRecord, ProviderError, RecordKind};

/// One record as Namecheap returns it from `getHosts` (and as we re-emit it
/// to `setHosts`). `address` carries the kind-specific payload verbatim; for
/// TXT it is the value as getHosts returned it, which `host_to_record` reads
/// through `txt_logical`.
#[derive(Clone, Deserialize)]
pub(crate) struct Host {
	#[serde(rename = "@Name", default)]
	pub(crate) name: String,
	#[serde(rename = "@Type", default)]
	pub(crate) kind: String,
	#[serde(rename = "@Address", default)]
	pub(crate) address: String,
	#[serde(rename = "@TTL", default)]
	pub(crate) ttl: u32,
	#[serde(rename = "@MXPref", default)]
	pub(crate) mx_pref: Option<u16>,
	#[serde(rename = "@Priority", default)]
	pub(crate) priority: Option<u16>,
	#[serde(rename = "@Weight", default)]
	pub(crate) weight: Option<u16>,
	#[serde(rename = "@Port", default)]
	pub(crate) port: Option<u16>,
}

#[derive(Deserialize)]
pub(crate) struct ApiResponse {
	#[serde(rename = "@Status")]
	pub(crate) status: String,
	#[serde(rename = "Errors", default)]
	pub(crate) errors: Option<ErrorsBlock>,
	#[serde(rename = "CommandResponse", default)]
	pub(crate) command_response: Option<CommandResponse>,
}

#[derive(Deserialize)]
pub(crate) struct ErrorsBlock {
	#[serde(rename = "Error", default)]
	pub(crate) errors: Vec<ApiError>,
}

#[derive(Deserialize)]
pub(crate) struct ApiError {
	#[serde(rename = "@Number", default)]
	pub(crate) number: String,
	#[serde(rename = "$text", default)]
	pub(crate) text: String,
}

#[derive(Deserialize)]
pub(crate) struct CommandResponse {
	#[serde(rename = "DomainDNSGetHostsResult", default)]
	pub(crate) hosts_result: Option<HostsResult>,
}

#[derive(Deserialize)]
pub(crate) struct HostsResult {
	// The getHosts example in the documentation writes `Host`; other
	// clients of the API read `host`. Either is accepted.
	#[serde(rename = "host", alias = "Host", default)]
	pub(crate) hosts: Vec<Host>,
}

/// Namecheap API error numbers we treat as auth failures (the operator's IP
/// is not on the whitelist, or the API key is disabled). All other error
/// numbers surface as [`ProviderError::Remote`] with the provider's text.
const AUTH_ERROR_NUMBERS: &[&str] = &["1012801", "1012802", "2011169"];

/// Pull the hosts list out of an [`ApiResponse`]. A response without the
/// `CommandResponse` or the hosts block is an error: the list is then unknown,
/// and writing it back would delete every host of the zone. A present block
/// with no host elements is an empty zone.
pub(crate) fn extract_hosts(api: ApiResponse) -> Result<Vec<Host>, ProviderError> {
	let cmd = api.command_response.ok_or_else(|| {
		ProviderError::Remote("getHosts answer without CommandResponse".to_string())
	})?;
	let hosts_result = cmd.hosts_result.ok_or_else(|| {
		ProviderError::Remote("getHosts answer without DomainDNSGetHostsResult".to_string())
	})?;
	Ok(hosts_result.hosts)
}

/// Read the body with a cap and parse it as an [`ApiResponse`], mapping HTTP
/// and Namecheap-level errors to typed errors.
pub(crate) async fn parse_response(
	response: reqwest::Response,
) -> Result<ApiResponse, ProviderError> {
	let status = response.status();
	if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
		return Err(ProviderError::Auth);
	}
	if !status.is_success() {
		return Err(ProviderError::Remote(format!("HTTP {status}")));
	}
	let body = crate::dns::providers::read_bounded(response, MAX_BODY).await?;
	let api: ApiResponse = from_str(&body)
		.map_err(|_| crate::dns::providers::answer::unparsable("Namecheap", None))?;
	if api.status.eq_ignore_ascii_case("ERROR") {
		let first = api
			.errors
			.and_then(|e| e.errors.into_iter().next())
			.unwrap_or(ApiError {
				number: String::new(),
				text: "namecheap api error".into(),
			});
		if AUTH_ERROR_NUMBERS.iter().any(|n| *n == first.number) {
			return Err(ProviderError::Auth);
		}
		return Err(ProviderError::Remote(if first.text.is_empty() {
			format!("namecheap error {}", first.number)
		} else {
			first.text
		}));
	}
	Ok(api)
}

/// Convert a [`Host`] back into the abstract [`DnsRecord`] form. A type
/// epistle does not publish (ALIAS, URL, URL301, FRAME, MXE) keeps its own
/// kind; `None` is only a record whose MX or SRV parts are missing.
pub(crate) fn host_to_record(host: Host, zone: &str) -> Option<DnsRecord> {
	let kind = RecordKind::from_token(&host.kind);
	let value = match kind {
		// getHosts does not document the TXT form either; a value this
		// provider wrote comes back as written, and one written quoted
		// (an older release did) reads as the same logical value.
		RecordKind::Txt => crate::dns::txt::txt_logical(&host.address),
		RecordKind::Mx => {
			let p = host.mx_pref?;
			format!("{} {}", p, host.address.trim_end_matches('.'))
		}
		RecordKind::Srv => {
			let p = host.priority?;
			let w = host.weight?;
			let port = host.port?;
			format!(
				"{} {} {} {}",
				p,
				w,
				port,
				host.address.trim_end_matches('.')
			)
		}
		_ => host.address.trim_end_matches('.').to_string(),
	};
	let name = if host.name == "@" {
		zone.to_string()
	} else {
		format!("{}.{}", host.name, zone)
	};
	Some(DnsRecord {
		name,
		kind,
		value,
		ttl: host.ttl,
		proxied: None,
	})
}

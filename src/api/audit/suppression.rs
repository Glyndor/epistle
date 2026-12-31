//! Changes to the suppression lists made through the API. The address is
//! written as the pseudonym the logs use, and the list by its scope.

use std::net::IpAddr;

use serde_json::json;

use crate::storage::audit_log::keep;

/// Stable event identifiers on the API audit target.
#[derive(Debug, Clone, Copy)]
pub enum SuppressionEvent {
	/// An address was put on a suppression list.
	Added,
	/// An address was taken off a suppression list.
	Removed,
}

impl SuppressionEvent {
	fn as_str(self) -> &'static str {
		match self {
			Self::Added => "suppression.added",
			Self::Removed => "suppression.removed",
		}
	}
}

/// One event per request that changed a suppression list. `list` names the
/// list: `server`, `tenant:<name>` or `account:<pseudonym>`. `key` is the label
/// of the API key that asked (never the key), `None` for the configured token.
pub fn log_suppression_change(
	event: SuppressionEvent,
	address: &str,
	list: &str,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	let address = crate::log_id::account(address);
	let key = key.unwrap_or("configured-token");
	tracing::info!(target: "epistle::api::audit", event = event.as_str(),
		address = %address, list = list,
		key = key, client_ip = %ip, "suppression change");
	keep(
		event.as_str(),
		&[
			("address", json!(address)),
			("list", json!(list)),
			("key", json!(key)),
			("client_ip", json!(ip)),
		],
	);
}

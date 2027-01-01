//! Sender reputation tallies reset through the API, with the key that reset
//! them and no bearer in the event, or on the command line.
//!
//! The tallies belong to the server and not to a tenant, so the domain of the
//! sender is stored as `sender_domain`: a key confined to domains reads the
//! lines that carry `domain`, and these are not for it.

use std::net::IpAddr;

use serde_json::json;

use crate::storage::audit_log::keep;

/// The event a reset of one domain's tally writes.
const RESET: &str = "reputation.reset";

/// One line per reset that removed a tally, or whose outcome is not known.
/// `key` is the label of the API key (never the key); `None` for the
/// configured token. `outcome` is `removed` or `unknown`: `unknown` is a reset
/// whose wait ran out, which may still have committed.
pub fn log_reputation_reset(
	domain: &str,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
	outcome: &str,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	let key = key.unwrap_or("configured-token");
	tracing::info!(target: "epistle::api::audit", event = RESET,
		sender_domain = domain, key = key, outcome = outcome,
		client_ip = %ip, "reputation change");
	keep(
		RESET,
		&[
			("sender_domain", json!(domain)),
			("key", json!(key)),
			("outcome", json!(outcome)),
			("client_ip", json!(ip)),
		],
	);
}

/// The line of a reset made on the command line, which removed a tally.
/// `sender` is what the command named: a domain, or the address of one sender
/// of a shared domain, which is written as its pseudonym next to its domain.
pub fn log_reputation_reset_by_command(sender: &str) {
	let sender = sender.to_ascii_lowercase();
	let (address, domain) = match sender.rsplit_once('@') {
		Some((_, domain)) => (Some(crate::log_id::account(&sender)), domain),
		None => (None, sender.as_str()),
	};
	tracing::info!(target: "epistle::api::audit", event = RESET,
		sender_domain = domain, address = address.as_deref(),
		source = "cli", outcome = "removed", "reputation change");
	let mut fields = vec![
		("sender_domain", json!(domain)),
		("source", json!("cli")),
		("outcome", json!("removed")),
	];
	if let Some(address) = &address {
		fields.push(("address", json!(address)));
	}
	keep(RESET, &fields);
}

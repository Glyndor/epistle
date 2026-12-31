//! Sender reputation tallies reset through the API, with the key that reset
//! them and no bearer in the event.

use std::net::IpAddr;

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
		domain = domain, key = key, outcome = outcome,
		client_ip = %ip, "reputation change");
}

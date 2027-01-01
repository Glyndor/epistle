//! Changes to an account made through the API, with the key that made them.
//! The account is written as the pseudonym the logs use, and no secret is in
//! an event.
//!
//! The suspension events are the ones the management route that suspends and
//! resumes an account writes: the same names, the same fields and the same
//! rule about a request that found the account already in the state asked
//! for. The quota events are written once for every write of a quota, and the
//! address events once for every address written or taken off, next to the
//! domain in the clear.

use std::net::IpAddr;

use serde_json::json;

use crate::storage::audit_log::keep;

/// Stable event identifiers on the API audit target.
#[derive(Debug, Clone, Copy)]
pub enum SuspensionEvent {
	/// Suspended an account: it stops authenticating, its mail stays.
	Disabled,
	/// Resumed an account.
	Enabled,
}

impl SuspensionEvent {
	fn as_str(self) -> &'static str {
		match self {
			Self::Disabled => "account.disabled",
			Self::Enabled => "account.enabled",
		}
	}
}

/// One privileged change, with the key that made it. `key` is the label of
/// the API key (never the key); `None` for the configured token, which is
/// reported as `configured-token` so the field is never absent.
pub fn log_privilege_change_by_key(
	event: super::AuditEvent,
	account: &str,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	let account = crate::log_id::account(account);
	let key = key.unwrap_or("configured-token");
	tracing::info!(target: "epistle::api::audit", event = event.as_str(),
		account = %account,
		key = key, client_ip = %ip, "privilege change");
	keep(
		event.as_str(),
		&[
			("account", json!(account)),
			("key", json!(key)),
			("client_ip", json!(ip)),
		],
	);
}

/// One event per durable change; a request that found the account already in
/// the state asked for writes none. `key` is the label of the API key (never
/// the key); `None` for the configured token.
pub fn log_suspension_change(
	event: SuspensionEvent,
	account: &str,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	let account = crate::log_id::account(account);
	let key = key.unwrap_or("configured-token");
	tracing::info!(target: "epistle::api::audit", event = event.as_str(),
		account = %account,
		key = key, client_ip = %ip, "account change");
	keep(
		event.as_str(),
		&[
			("account", json!(account)),
			("key", json!(key)),
			("client_ip", json!(ip)),
		],
	);
}

/// Stable event identifiers on the API audit target.
#[derive(Debug, Clone, Copy)]
pub enum QuotaEvent {
	/// Set the storage quota of an account.
	Set,
	/// Put an account back on the server default.
	Cleared,
}

impl QuotaEvent {
	fn as_str(self) -> &'static str {
		match self {
			Self::Set => "account.quota_set",
			Self::Cleared => "account.quota_cleared",
		}
	}
}

/// One event per write of a quota, with the quota it left; `0` stands for
/// none, the server default.
pub fn log_quota_change(
	event: QuotaEvent,
	account: &str,
	quota_bytes: Option<u64>,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	let account = crate::log_id::account(account);
	let key = key.unwrap_or("configured-token");
	let quota_bytes = quota_bytes.unwrap_or(0);
	tracing::info!(target: "epistle::api::audit", event = event.as_str(),
		account = %account, quota_bytes = quota_bytes,
		key = key, client_ip = %ip, "account change");
	keep(
		event.as_str(),
		&[
			("account", json!(account)),
			("quota_bytes", json!(quota_bytes)),
			("key", json!(key)),
			("client_ip", json!(ip)),
		],
	);
}

/// Stable event identifiers on the API audit target.
#[derive(Debug, Clone, Copy)]
pub enum AddressEvent {
	/// Gave an account an address.
	Added,
	/// Took an address off an account.
	Removed,
}

impl AddressEvent {
	fn as_str(self) -> &'static str {
		match self {
			Self::Added => "account.address_added",
			Self::Removed => "account.address_removed",
		}
	}
}

/// One event per durable change; a refused write emits none. The address is
/// written as its pseudonym, and its domain in the clear.
pub fn log_address_change(
	event: AddressEvent,
	account: &str,
	address: &str,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
	let account = crate::log_id::account(account);
	let address = crate::log_id::account(address);
	let key = key.unwrap_or("configured-token");
	tracing::info!(target: "epistle::api::audit", event = event.as_str(),
		account = %account,
		address = %address, domain = %domain,
		key = key, client_ip = %ip, "account change");
	keep(
		event.as_str(),
		&[
			("account", json!(account)),
			("address", json!(address)),
			("domain", json!(domain)),
			("key", json!(key)),
			("client_ip", json!(ip)),
		],
	);
}

/// The line of [`super::log_privilege_change`] for a change made on the
/// command line, which has no peer address.
pub fn log_privilege_change_by_command(
	event: super::AuditEvent,
	account: &str,
	id: Option<crate::directory_store::AccountId>,
) {
	let account = pseudonym_for_command(account, id);
	tracing::info!(
		target: "epistle::api::audit",
		event = event.as_str(),
		account = %account,
		source = "cli",
		"privilege change"
	);
	// A removal is stored once, by `log_account_removal`, which has the counts.
	if !matches!(event, super::AuditEvent::AccountRemoved) {
		keep(
			event.as_str(),
			&[("account", json!(account)), ("source", json!("cli"))],
		);
	}
}

/// The pseudonym of the account a command changed: that of the identifier it
/// held before the change (after it, for a creation), which is what a key
/// confined to a domain recognises. An account without one is shown by its
/// name.
pub(super) fn pseudonym_for_command(
	account: &str,
	id: Option<crate::directory_store::AccountId>,
) -> String {
	id.map_or_else(
		|| crate::log_id::account(account),
		|id| crate::log_id::of(&id),
	)
}

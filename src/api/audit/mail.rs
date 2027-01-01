//! Changes to a sieve script, to the automatic reply and to a held send, made
//! through JMAP or the REST API. Each line names the account, the object, what
//! was done, the label of the key that asked (never the key) and the client
//! address. The text of a script or of a reply and the addresses of other
//! people are never written.

use std::net::IpAddr;

use serde_json::json;
use uuid::Uuid;

use crate::storage::audit_log::keep;

/// The line of a script that a `SieveScript/set` call created, changed or
/// destroyed. `action` is `created`, `updated` or `destroyed`; `script` is the
/// id of the script, never its name or its content.
pub fn log_sieve_script_change(
	account: &str,
	script: &str,
	action: &str,
	key: Option<&str>,
	client_ip: Option<IpAddr>,
) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	tracing::info!(target: "epistle::api::audit", event = "sieve.script_changed",
		account = %crate::log_id::account(account), object = "SieveScript", id = script,
		action = action, key = key.unwrap_or("configured-token"), client_ip = %ip,
		"sieve script changed");
	keep(
		"sieve.script_changed",
		&[
			("account", json!(crate::log_id::account(account))),
			("object", json!("SieveScript")),
			("id", json!(script)),
			("action", json!(action)),
			("key", json!(key.unwrap_or("configured-token"))),
			("client_ip", json!(ip)),
		],
	);
}

/// The line of the automatic reply of `account` when a `VacationResponse/set`
/// call wrote it. The subject and the text of the reply are not written.
pub fn log_vacation_change(account: &str, key: Option<&str>, client_ip: Option<IpAddr>) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	tracing::info!(target: "epistle::api::audit", event = "vacation.changed",
		account = %crate::log_id::account(account), object = "VacationResponse",
		id = "singleton", action = "updated", key = key.unwrap_or("configured-token"),
		client_ip = %ip, "vacation reply changed");
	keep(
		"vacation.changed",
		&[
			("account", json!(crate::log_id::account(account))),
			("object", json!("VacationResponse")),
			("id", json!("singleton")),
			("action", json!("updated")),
			("key", json!(key.unwrap_or("configured-token"))),
			("client_ip", json!(ip)),
		],
	);
}

/// The line of a message that its sender took back while the send delay still
/// held it. The recipients and the subject of the message are not written.
pub fn log_send_cancelled(id: Uuid, account: &str, key: Option<&str>, client_ip: Option<IpAddr>) {
	let ip = client_ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
	tracing::info!(target: "epistle::api::audit", event = "send.cancelled", id = %id,
		account = %crate::log_id::account(account), key = key.unwrap_or("configured-token"),
		client_ip = %ip, "held send cancelled by its sender");
	keep(
		"send.cancelled",
		&[
			("id", json!(id.to_string())),
			("account", json!(crate::log_id::account(account))),
			("key", json!(key.unwrap_or("configured-token"))),
			("client_ip", json!(ip)),
		],
	);
}

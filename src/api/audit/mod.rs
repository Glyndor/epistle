//! Security event audit: emit a `tracing::info!` with structured fields for
//! every privilege change made through the management API.
//!
//! The shape is stable: target `epistle::api::audit`, fields `event`,
//! `account`, `client_ip`, plus the message. The events that name the key
//! that made the change carry a `key` field with its label (never the
//! key). Operators correlate these from the JSON log output. The four
//! privileged handlers (`create`, `remove`,
//! `set_password`, the second-factor handlers, `disable_totp`) call
//! [`log_privilege_change`] after a successful state change so an operator
//! with the bearer token cannot reset the 2FA of any account, receive the
//! new secret in the response, and leave no trace.
//!
//! SCIM writes the same events for the same changes: a password it sets
//! is an `account.password_reset`, and an account it suspends or enables
//! again is an `account.disabled` or an `account.enabled`, the events the
//! management route writes; the reset SCIM makes also names the key that
//! asked. An identity provider that provisions accounts therefore leaves the
//! same trace as an operator at a terminal.
//!
//! What is never logged: the TOTP secret, the password hash, the SCRAM
//! credentials, the plaintext password, and the bearer token. Those stay
//! in the request and response; the audit channel only carries the
//! fact that a privileged action happened.
//!
//! With `[audit] keep_days`, each of these events is also stored by
//! [`crate::storage::audit_log`], with the values its line carries. The
//! authentication attempts, on `epistle::auth`, are not, nor is `auth.busy`,
//! an attempt left undecided under load: whoever sends attempts sets how many
//! there are, so stored they would fill the log.

use std::net::IpAddr;

use serde_json::{Value, json};

use crate::config::Protocol;
use crate::storage::audit_log::keep;

mod account_edit;
mod alias;
mod ban;
mod carried;
mod delivery;
mod domain;
mod keys;
mod mail;
mod queue;
mod suppression;
pub use account_edit::{
	AddressEvent, QuotaEvent, SuspensionEvent, log_address_change, log_privilege_change_by_command,
	log_privilege_change_by_key, log_quota_change, log_suspension_change,
};
pub use alias::{AliasEvent, log_alias_change};
pub use ban::{BanEvent, log_ban_change};
pub use carried::Carried;
pub use delivery::reputation::{log_reputation_reset, log_reputation_reset_by_command};
pub use domain::{DomainEvent, log_domain_change};
pub use keys::{KeyEvent, log_key_change};
pub use mail::{log_send_cancelled, log_sieve_script_change, log_vacation_change};
pub use queue::{QueueEvent, log_queue_change, log_queue_removed};
pub use suppression::{SuppressionEvent, log_suppression_change};

/// A privileged action taken against an account through the management API.
///
/// Each variant maps to a stable string in the `event` field of the emitted
/// tracing event; operators grep/filter on it.
#[derive(Debug, Clone, Copy)]
pub enum AuditEvent {
	/// A dynamic account was created.
	AccountCreated,
	/// A dynamic account was removed.
	AccountRemoved,
	/// The removal of a dynamic account stopped after part of its footprint
	/// was cleared: the account may still exist and the removal can be run
	/// again.
	AccountRemovalIncomplete,
	/// A dynamic account's password (argon2id hash + SCRAM) was replaced.
	PasswordReset,
	/// A fresh TOTP secret was generated and stored for a dynamic account.
	TotpEnrolled,
	/// A dynamic account's TOTP secret was cleared (2FA disabled).
	TotpDisabled,
	/// The recovery codes of a second factor were replaced.
	TotpRecoveryReplaced,
	/// A masked email address was minted for an account.
	MaskedCreated,
	/// A masked email address was disabled or re-enabled.
	MaskedUpdated,
	/// A masked email address was removed from an account.
	MaskedRemoved,
	/// A public key of an account was added.
	PublicKeyAdded,
	/// A public key of an account was removed.
	PublicKeyRemoved,
	/// An account's display name was set or cleared.
	DisplayNameChanged,
	/// A message was put back from an account's archive into its mailbox.
	ArchiveRestored,
	/// An app password was made for an account. The secret is not in the line.
	AppPasswordCreated,
	/// An app password of an account was revoked.
	AppPasswordRevoked,
	/// An account's forward addresses were replaced. They are not in the line.
	ForwardChanged,
	/// An account's catch-all domains were replaced.
	CatchAllChanged,
	/// An account's sign-in protocols or its send and receive switches changed.
	ServicesChanged,
	/// Every sign-in of an account was ended.
	SignedOut,
	/// A password-based authentication attempt (PLAIN, LOGIN, IMAP LOGIN,
	/// WebDAV Basic, ManageSieve PLAIN, the API's credential-verification
	/// endpoints) accepted the presented credentials and resolved an account.
	LoginSucceeded,
	/// The same attempt was rejected: the login was unknown, the account was
	/// disabled, the password did not match, an app-password CIDR did not
	/// admit the peer, or an LDAP bind failed.
	LoginFailed,
	/// A password-based attempt could not be decided because the LDAP
	/// directory was busy or unreachable. Written the same way for every
	/// login, so the log shows the attempts without saying which logins exist.
	AuthBusy,
	/// A submission was refused because the account would exceed the
	/// rolling 24h cap on first-time recipients
	/// (`Config::new_recipients_per_day`). The fast-evolving exfiltration
	/// signal: a compromised account that stays under the per-minute rate
	/// limit but fans out to fresh addresses.
	SendLimited,
}

impl AuditEvent {
	/// The stable, dotted identifier written to the `event` field.
	fn as_str(self) -> &'static str {
		match self {
			AuditEvent::AccountCreated => "account.created",
			AuditEvent::AccountRemoved => "account.removed",
			AuditEvent::AccountRemovalIncomplete => "account.removal_incomplete",
			AuditEvent::PasswordReset => "account.password_reset",
			AuditEvent::TotpEnrolled => "account.totp_enrolled",
			AuditEvent::TotpDisabled => "account.totp_disabled",
			AuditEvent::TotpRecoveryReplaced => "account.totp_recovery_codes_replaced",
			AuditEvent::MaskedCreated => "masked.created",
			AuditEvent::MaskedUpdated => "masked.updated",
			AuditEvent::MaskedRemoved => "masked.removed",
			AuditEvent::PublicKeyAdded => "public_key.added",
			AuditEvent::PublicKeyRemoved => "public_key.removed",
			AuditEvent::DisplayNameChanged => "account.display_name_changed",
			AuditEvent::ArchiveRestored => "account.archive_restored",
			AuditEvent::AppPasswordCreated => "app_password.created",
			AuditEvent::AppPasswordRevoked => "app_password.revoked",
			AuditEvent::ForwardChanged => "account.forward_changed",
			AuditEvent::CatchAllChanged => "account.catch_all_changed",
			AuditEvent::ServicesChanged => "account.services_changed",
			AuditEvent::SignedOut => "account.signed_out",
			AuditEvent::LoginSucceeded => "auth.login_succeeded",
			AuditEvent::LoginFailed => "auth.login_failed",
			AuditEvent::AuthBusy => "auth.busy",
			AuditEvent::SendLimited => "send.new_recipients_limited",
		}
	}
}

/// Emit a structured audit event for a privileged API action.
///
/// `account` is the affected account name. `client_ip` is the source IP
/// extracted by `require_bearer_token` from the `ConnectInfo<SocketAddr>`
/// extension; in tests it is `None`, which is rendered as the literal
/// `unknown` so the field is always present and never null in operator
/// queries. Never logged: the TOTP secret, the password hash, the SCRAM
/// credentials, the plaintext password, and the bearer token.
pub fn log_privilege_change(event: AuditEvent, account: &str, client_ip: Option<IpAddr>) {
	let client_ip = client_ip
		.map(|ip| ip.to_string())
		.unwrap_or_else(|| "unknown".to_string());
	let account = crate::log_id::account(account);
	tracing::info!(
		target: "epistle::api::audit",
		event = event.as_str(),
		account = %account,
		client_ip = %client_ip,
		"privilege change"
	);
	// A removal is stored once, by `log_account_removal`, which has the counts.
	if !matches!(event, AuditEvent::AccountRemoved) {
		keep(
			event.as_str(),
			&[("account", json!(account)), ("client_ip", json!(client_ip))],
		);
	}
}

/// Emit a structured audit event for a submission refused because the
/// account would exceed the daily new-recipient cap. Carries the
/// numbers (count of new recipients, configured limit) so an operator
/// chasing an exfiltration signal can read them straight off the log
/// line without correlating with the metric counter.
///
/// `client_ip` follows the same `unknown` convention as
/// [`log_privilege_change`]. This is the only emitter in this module
/// that takes numeric fields, because it is the only one whose event
/// is data-shaped rather than action-shaped.
pub fn log_send_limited(account: &str, client_ip: Option<IpAddr>, count: u32, limit: u32) {
	let client_ip = client_ip
		.map(|ip| ip.to_string())
		.unwrap_or_else(|| "unknown".to_string());
	let account = crate::log_id::account(account);
	tracing::info!(
		target: "epistle::api::audit",
		event = AuditEvent::SendLimited.as_str(),
		account = %account,
		client_ip = %client_ip,
		count = count,
		limit = limit,
		"submission limited by daily new-recipient cap"
	);
	keep(
		AuditEvent::SendLimited.as_str(),
		&[
			("account", json!(account)),
			("client_ip", json!(client_ip)),
			("count", json!(count)),
			("limit", json!(limit)),
		],
	);
}

/// Emit the per-record counts an account-removal call returned. Each
/// tally is a separate structured field on the same `epistle::api::audit`
/// event with `event = account.removed`, so an operator can filter on the
/// `mailbox_files`, `masked_addresses`, `app_passwords`,
/// `suppressed_addresses`, `correspondent_addresses`, `queued_discarded`
/// and `queued_left` fields directly: no second log line to correlate.
pub fn log_account_removal(
	account: &str,
	client_ip: Option<IpAddr>,
	counts: &crate::directory_store::Removed,
	addresses: &[String],
) {
	let account = crate::log_id::account(account);
	account_removed(&account, client_ip, counts, addresses);
}

/// [`log_account_removal`] for a command, which names the account by the
/// identifier it held before the removal.
pub fn log_account_removal_by_command(
	account: &str,
	id: Option<crate::directory_store::AccountId>,
	counts: &crate::directory_store::Removed,
	addresses: &[String],
) {
	let account = account_edit::pseudonym_for_command(account, id);
	account_removed(&account, None, counts, addresses);
}

/// Whether the stored lines named `event` hold in `domain` every domain the
/// account they are about had: those [`with_domains`] completes.
pub(crate) fn holds_every_domain(event: &str) -> bool {
	[
		AuditEvent::AccountRemoved,
		AuditEvent::AccountRemovalIncomplete,
	]
	.iter()
	.any(|removal| removal.as_str() == event)
}

/// `fields` with the domains of `addresses`, the ones the account had before
/// the removal, in `domain`: what a key confined to a domain recognises once
/// the account is gone. One domain is a string, several are a list, and no
/// address is stored.
fn with_domains<'a>(
	mut fields: Vec<(&'a str, Value)>,
	addresses: &[String],
) -> Vec<(&'a str, Value)> {
	let mut domains: Vec<String> = addresses
		.iter()
		.filter_map(|address| address.rsplit_once('@'))
		.map(|(_, domain)| domain.to_ascii_lowercase())
		.collect();
	domains.sort();
	domains.dedup();
	match domains.as_slice() {
		[] => {}
		[domain] => fields.push(("domain", json!(domain))),
		_ => fields.push(("domain", json!(domains))),
	}
	fields
}

fn account_removed(
	account: &str,
	client_ip: Option<IpAddr>,
	counts: &crate::directory_store::Removed,
	addresses: &[String],
) {
	let client_ip = client_ip
		.map(|ip| ip.to_string())
		.unwrap_or_else(|| "unknown".to_string());
	tracing::info!(
		target: "epistle::api::audit",
		event = AuditEvent::AccountRemoved.as_str(),
		account = %account,
		client_ip = %client_ip,
		mailbox_files = counts.mailbox_files,
		masked_addresses = counts.masked_addresses,
		app_passwords = counts.app_passwords,
		suppressed_addresses = counts.suppressed_addresses,
		correspondent_addresses = counts.correspondent_addresses,
		queued_discarded = counts.queued_messages_discarded,
		queued_left = counts.queued_messages_left,
		"account removed with footprint cleared"
	);
	let fields = vec![
		("account", json!(account)),
		("client_ip", json!(client_ip)),
		("mailbox_files", json!(counts.mailbox_files)),
		("masked_addresses", json!(counts.masked_addresses)),
		("app_passwords", json!(counts.app_passwords)),
		("suppressed_addresses", json!(counts.suppressed_addresses)),
		(
			"correspondent_addresses",
			json!(counts.correspondent_addresses),
		),
		("queued_discarded", json!(counts.queued_messages_discarded)),
		("queued_left", json!(counts.queued_messages_left)),
	];
	let fields = with_domains(fields, addresses);
	keep(AuditEvent::AccountRemoved.as_str(), &fields);
}

/// Emit the line of a removal that failed after it had begun to clear the
/// account's footprint. It is not `account.removed`: the account may still be
/// there, with part of what it held gone, and the removal is to be repeated.
pub fn log_account_removal_incomplete(
	account: &str,
	client_ip: Option<IpAddr>,
	addresses: &[String],
) {
	let client_ip = client_ip
		.map(|ip| ip.to_string())
		.unwrap_or_else(|| "unknown".to_string());
	let account = crate::log_id::account(account);
	tracing::warn!(
		target: "epistle::api::audit",
		event = AuditEvent::AccountRemovalIncomplete.as_str(),
		account = %account,
		client_ip = %client_ip,
		"account removal stopped after part of its footprint was cleared"
	);
	let fields = vec![("account", json!(account)), ("client_ip", json!(client_ip))];
	let fields = with_domains(fields, addresses);
	keep(AuditEvent::AccountRemovalIncomplete.as_str(), &fields);
}

/// [`log_account_removal_incomplete`] for a command.
pub fn log_account_removal_incomplete_by_command(
	account: &str,
	id: Option<crate::directory_store::AccountId>,
	addresses: &[String],
) {
	let account = account_edit::pseudonym_for_command(account, id);
	tracing::warn!(
		target: "epistle::api::audit",
		event = AuditEvent::AccountRemovalIncomplete.as_str(),
		account = %account,
		source = "cli",
		"account removal stopped after part of its footprint was cleared"
	);
	let fields = vec![("account", json!(account)), ("source", json!("cli"))];
	let fields = with_domains(fields, addresses);
	keep(AuditEvent::AccountRemovalIncomplete.as_str(), &fields);
}

/// Emit a structured audit event for a password-based authentication attempt
/// (PLAIN / LOGIN / IMAP LOGIN / WebDAV Basic / ManageSieve PLAIN / API
/// credential-verification). `login` is whatever the client presented as
/// the authcid — for a failed attempt that name may not resolve to any
/// account, in which case `account` is `None` and is rendered as `unknown`.
/// The plaintext password and the TOTP code (when the account has 2FA) are
/// never written to the log: only the result and the identifiers needed to
/// correlate one attempt with the next do. `client_ip` follows the same
/// `unknown` convention as [`log_privilege_change`]. `protocol` is the
/// authentication path the request reached the server through (SMTP
/// submission, IMAP, POP3, ManageSieve, the API, OAuth approval, WebDAV);
/// operators correlate per-protocol blocks, and a rejection on a path the
/// account never opted into is recorded as `auth.login_failed` like any
/// other failure.
pub fn log_auth_attempt(
	event: AuditEvent,
	login: &str,
	account: Option<&str>,
	client_ip: Option<IpAddr>,
	protocol: Protocol,
) {
	let client_ip = client_ip
		.map(|ip| ip.to_string())
		.unwrap_or_else(|| "unknown".to_string());
	let account = account.map_or_else(|| "unknown".to_string(), crate::log_id::account);
	tracing::info!(
		target: "epistle::auth",
		event = event.as_str(),
		login = %crate::log_id::account(login),
		account = %account,
		client_ip = %client_ip,
		protocol = protocol.as_str(),
		"authentication attempt"
	);
}

/// What left an attempt undecided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Busy {
	/// The LDAP directory. `reached` says whether the bind went out to it.
	Ldap {
		/// Whether the bind went out to the directory.
		reached: bool,
	},
	/// The second factor store, held by another writer.
	SecondFactor,
}

/// Emit `auth.busy`: an attempt left undecided. The fields are the same for
/// every login.
pub fn log_auth_busy(login: &str, client_ip: Option<IpAddr>, protocol: Protocol, busy: Busy) {
	let client_ip = client_ip
		.map(|ip| ip.to_string())
		.unwrap_or_else(|| "unknown".to_string());
	let (reason, reached) = match busy {
		Busy::Ldap { reached } => ("ldap", reached),
		Busy::SecondFactor => ("second_factor", false),
	};
	tracing::info!(
		target: "epistle::auth",
		event = AuditEvent::AuthBusy.as_str(),
		login = %crate::log_id::account(login),
		client_ip = %client_ip,
		protocol = protocol.as_str(),
		reached = reached,
		reason = reason,
		"authentication attempt left undecided"
	);
}

#[cfg(test)]
pub(crate) mod tests;

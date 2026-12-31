//! Every route that changes something names the audit events it writes, or
//! the reason it writes none. The routers are walked the way `route_openapi`
//! walks them: a route that is not a read and has no entry in `ROUTES` fails,
//! and so does an event name that no audit source writes out.

use std::path::Path;

use super::route_openapi::registered;

/// What a route writes to the audit target, or why it writes nothing.
enum Audit {
	/// The events it writes, one line for each change it makes.
	Writes(&'static [&'static str]),
	/// It makes no change that needs a line; the reason says why.
	Exempt(&'static str),
}

use Audit::{Exempt, Writes};

/// Every route that is not a read, by method and path as the routers register
/// it.
const ROUTES: &[(&str, &str, Audit)] = &[
	(
		"POST",
		"/api/v1/auth/verify",
		Exempt("checks a login, and the attempt is written as an auth line"),
	),
	("POST", "/api/v1/keys", Writes(&["key.created"])),
	("DELETE", "/api/v1/keys/{label}", Writes(&["key.revoked"])),
	("POST", "/api/v1/bans", Writes(&["ban.added"])),
	("POST", "/api/v1/bans/allow", Writes(&["ban.allow_added"])),
	(
		"DELETE",
		"/api/v1/bans/allow/{cidr}",
		Writes(&["ban.allow_removed"]),
	),
	("DELETE", "/api/v1/bans/{subject}", Writes(&["ban.removed"])),
	(
		"DELETE",
		"/api/v1/antispam/reputation/{domain}",
		Writes(&["reputation.reset"]),
	),
	("POST", "/api/v1/domains", Writes(&["domain.added"])),
	(
		"PUT",
		"/api/v1/domains/{domain}",
		Writes(&["domain.updated"]),
	),
	(
		"DELETE",
		"/api/v1/domains/{domain}",
		Writes(&["domain.removed"]),
	),
	(
		"POST",
		"/api/v1/domains/{domain}/enable",
		Writes(&["domain.enabled"]),
	),
	(
		"POST",
		"/api/v1/domains/{domain}/disable",
		Writes(&["domain.disabled"]),
	),
	(
		"POST",
		"/api/v1/domains/{domain}/aliases",
		Writes(&["domain.alias_added"]),
	),
	(
		"DELETE",
		"/api/v1/domains/{domain}/aliases/{alias}",
		Writes(&["domain.alias_removed"]),
	),
	("POST", "/api/v1/aliases", Writes(&["alias.added"])),
	(
		"DELETE",
		"/api/v1/aliases/{alias}",
		Writes(&["alias.removed"]),
	),
	(
		"POST",
		"/api/v1/accounts",
		Writes(&["account.created", "account.password_reset"]),
	),
	(
		"DELETE",
		"/api/v1/accounts/{name}",
		Writes(&["account.removed", "account.removal_incomplete"]),
	),
	(
		"PUT",
		"/api/v1/accounts/{name}/password",
		Writes(&["account.password_reset"]),
	),
	(
		"PUT",
		"/api/v1/accounts/{name}/display_name",
		Writes(&["account.display_name_changed"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/addresses",
		Writes(&["account.address_added"]),
	),
	(
		"DELETE",
		"/api/v1/accounts/{name}/addresses/{address}",
		Writes(&["account.address_removed"]),
	),
	(
		"PUT",
		"/api/v1/accounts/{name}/quota",
		Writes(&["account.quota_set"]),
	),
	(
		"DELETE",
		"/api/v1/accounts/{name}/quota",
		Writes(&["account.quota_cleared"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/totp",
		Writes(&["account.totp_enrolled"]),
	),
	(
		"DELETE",
		"/api/v1/accounts/{name}/totp",
		Writes(&["account.totp_disabled"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/totp/confirm",
		Writes(&["account.totp_enrolled"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/totp/recovery-codes",
		Writes(&["account.totp_recovery_codes_replaced"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/disable",
		Writes(&["account.disabled"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/enable",
		Writes(&["account.enabled"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/masked",
		Writes(&["masked.created"]),
	),
	(
		"PATCH",
		"/api/v1/accounts/{name}/masked/{address}",
		Writes(&["masked.updated"]),
	),
	(
		"DELETE",
		"/api/v1/accounts/{name}/masked/{address}",
		Writes(&["masked.removed"]),
	),
	(
		"POST",
		"/api/v1/accounts/{name}/archive/{id}/restore",
		Writes(&["account.archive_restored"]),
	),
	(
		"POST",
		"/api/v1/queue/{id}/retry",
		Writes(&["queue.retried"]),
	),
	("POST", "/api/v1/queue/{id}/hold", Writes(&["queue.held"])),
	(
		"POST",
		"/api/v1/queue/{id}/release",
		Writes(&["queue.released"]),
	),
	("DELETE", "/api/v1/queue/{id}", Writes(&["queue.removed"])),
	(
		"POST",
		"/api/v1/suppression",
		Writes(&["suppression.added"]),
	),
	(
		"DELETE",
		"/api/v1/suppression/{address}",
		Writes(&["suppression.removed"]),
	),
	(
		"POST",
		"/api/v1/send",
		Exempt("submits a message as SMTP submission does; the delivery log records it"),
	),
	("DELETE", "/api/v1/send/{id}", Writes(&["send.cancelled"])),
	(
		"POST",
		"/scim/v2/Users",
		Writes(&[
			"account.created",
			"account.password_reset",
			"account.disabled",
		]),
	),
	(
		"PUT",
		"/scim/v2/Users/{id}",
		Writes(&[
			"account.password_reset",
			"account.disabled",
			"account.enabled",
		]),
	),
	(
		"PATCH",
		"/scim/v2/Users/{id}",
		Writes(&[
			"account.password_reset",
			"account.disabled",
			"account.enabled",
		]),
	),
	(
		"DELETE",
		"/scim/v2/Users/{id}",
		Writes(&["account.removed", "account.removal_incomplete"]),
	),
	(
		"POST",
		"/scim/v2/Groups",
		Exempt("answers 501 and changes nothing"),
	),
	(
		"PUT",
		"/scim/v2/Groups/{id}",
		Exempt("answers 501 and changes nothing"),
	),
	(
		"PATCH",
		"/scim/v2/Groups/{id}",
		Exempt("answers 501 and changes nothing"),
	),
	(
		"DELETE",
		"/scim/v2/Groups/{id}",
		Exempt("answers 501 and changes nothing"),
	),
	// The methods that change the account's settings write their own lines: a
	// sieve script, the automatic reply and a held send taken back. The other
	// methods change the caller's own mail, which IMAP changes do not audit
	// either, so they write none.
	(
		"POST",
		"/jmap/api",
		Writes(&["sieve.script_changed", "vacation.changed", "send.cancelled"]),
	),
	(
		"POST",
		"/jmap/upload/{account_id}",
		Exempt("stores an upload for a later method and changes no account or delivery"),
	),
	(
		"POST",
		"/oauth/token",
		Exempt("exchanges or refreshes tokens for the client holding them; the sign-in is audited"),
	),
	(
		"POST",
		"/oauth/revoke",
		Exempt("the holder revokes its own token"),
	),
	(
		"POST",
		"/oauth/device_authorization",
		Exempt("opens a pending grant that changes no credential"),
	),
	(
		"POST",
		"/oauth/device/approve",
		Exempt("approves after a sign-in, which is audited as auth.login_succeeded"),
	),
	(
		"POST",
		"/oauth/authorize",
		Exempt("issues a code after a sign-in, which is audited as auth.login_succeeded"),
	),
	(
		"POST",
		"/autodiscover/autodiscover.xml",
		Exempt("answers the server's mail settings and changes nothing"),
	),
];

/// The text of every source file of the audit module, where each event name
/// is written out.
fn audit_sources() -> Vec<String> {
	let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/audit");
	let mut texts = Vec::new();
	let mut pending = vec![dir];
	while let Some(current) = pending.pop() {
		for entry in std::fs::read_dir(current).expect("the audit module") {
			let path = entry.expect("a directory entry").path();
			if path.is_dir() {
				if path.file_name().is_some_and(|name| name != "tests") {
					pending.push(path);
				}
			} else if path.extension().is_some_and(|ext| ext == "rs") {
				texts.push(std::fs::read_to_string(&path).expect("a source file"));
			}
		}
	}
	texts
}

#[test]
fn every_route_that_changes_something_names_its_audit_events() {
	let mut missing = Vec::new();
	for (method, path) in registered() {
		if matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
			continue;
		}
		let named = ROUTES
			.iter()
			.any(|(m, p, _)| *m == method.as_str() && *p == path.as_str());
		if !named {
			missing.push(format!("{method} {path}"));
		}
	}
	assert!(
		missing.is_empty(),
		"routes that change something and name no audit event or reason: {missing:#?}"
	);
}

#[test]
fn every_entry_is_a_registered_route_and_names_a_real_event_or_a_reason() {
	let paths = registered();
	let sources = audit_sources();
	let mut wrong = Vec::new();
	for (method, path, audit) in ROUTES {
		if !paths.contains(&(method.to_string(), path.to_string())) {
			wrong.push(format!("not registered: {method} {path}"));
		}
		match audit {
			Writes([]) => {
				wrong.push(format!("{method} {path} names no event"));
			}
			Writes(events) => {
				for event in events.iter() {
					let quoted = format!("\"{event}\"");
					if !sources.iter().any(|text| text.contains(&quoted)) {
						wrong.push(format!(
							"{method} {path} names {event}, which no audit source writes"
						));
					}
				}
			}
			Exempt("") => {
				wrong.push(format!("{method} {path} gives no reason"));
			}
			Exempt(_) => {}
		}
	}
	assert!(wrong.is_empty(), "{wrong:#?}");
}

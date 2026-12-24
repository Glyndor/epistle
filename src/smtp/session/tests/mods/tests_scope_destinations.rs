//! A recipient an account may not write to stays refused whichever way it is
//! written: through an alias, a sub-address or a domain alias, and a log line
//! for the refusal names the account by its pseudonym.

use tracing_subscriber::layer::SubscriberExt;

use super::tests_basic::reply_code;
use super::tests_scope_refusal::{lists, rcpt};
use super::*;
use crate::cli::trace::capture::{Capture, CapturedEvent, keep_callsites_live};

const REFUSED: &str = "550 5.7.1 sending to this recipient is not allowed\r\n";

/// `alice` writes at `a.example`. `bob` is at `b.example`, `carol` at
/// `a.example` with `carol+news@a.example` an address of `dave`, and
/// `team@a.example` is an alias for bob. `alias.example` is a domain alias of
/// `a.example`.
fn directory() -> Arc<Directory> {
	let team = crate::smtp::directory::AliasSpec {
		members: vec!["bob@b.example".to_string()],
		senders: Vec::new(),
		hidden: true,
		list_id: None,
	};
	Arc::new(
		Directory::new(
			["a.example".to_string(), "b.example".to_string()],
			[
				("alice@a.example".to_string(), "alice".to_string()),
				("bob@b.example".to_string(), "bob".to_string()),
				("robert@b.example".to_string(), "bob".to_string()),
				("carol@a.example".to_string(), "carol".to_string()),
				("carol+news@a.example".to_string(), "dave".to_string()),
			],
		)
		.with_aliases([("team@a.example".to_string(), team)])
		.with_domain_aliases([("alias.example".to_string(), "a.example".to_string())]),
	)
}

/// A session of `alice` held to the `deny_recipients` of her account scope.
fn session(denied: &[&str]) -> Session {
	let entries: Vec<String> = denied.iter().map(|entry| format!("{entry:?}")).collect();
	let scope = format!(
		"[[antispam_scope]]\naccount = \"alice\"\n[antispam_scope.senders]\ndeny_recipients = [{}]\n",
		entries.join(", ")
	);
	let mut session = Session::new("mail.example.org")
		.with_directory(directory())
		.with_scopes(lists(&scope));
	session.mark_authenticated_for_test("alice");
	session.command_line("EHLO client.example.org");
	assert_eq!(
		reply_code(&session.command_line("MAIL FROM:<alice@a.example>")),
		250
	);
	session
}

#[test]
fn an_alias_reaches_a_denied_member_and_is_refused() {
	let mut session = session(&["b.example"]);
	assert_eq!(rcpt(&mut session, "bob@b.example"), REFUSED, "direct");
	assert_eq!(rcpt(&mut session, "team@a.example"), REFUSED, "the alias");
	assert!(rcpt(&mut session, "carol@a.example").starts_with("250 "));
}

#[test]
fn a_sub_address_is_refused_when_its_base_address_is_denied() {
	let mut session = session(&["carol@a.example"]);
	for recipient in ["carol@a.example", "carol+other@a.example"] {
		assert_eq!(rcpt(&mut session, recipient), REFUSED, "{recipient}");
	}
}

#[test]
fn a_sub_address_that_an_account_owns_is_judged_as_itself() {
	let mut session = session(&["carol@a.example"]);
	assert!(
		rcpt(&mut session, "carol+news@a.example").starts_with("250 "),
		"the address belongs to dave, not to carol"
	);
}

#[test]
fn a_remote_sub_address_is_not_stripped() {
	let mut session = session(&["x@example.net"]);
	assert_eq!(rcpt(&mut session, "x@example.net"), REFUSED);
	assert!(
		rcpt(&mut session, "x+tag@example.net").starts_with("250 "),
		"the server does not know what a remote domain makes of a tag"
	);
}

#[test]
fn a_domain_alias_reaches_the_address_it_stands_for() {
	let mut session = session(&["carol@a.example"]);
	assert_eq!(rcpt(&mut session, "carol@alias.example"), REFUSED);
}

#[test]
fn another_address_of_a_denied_account_is_refused() {
	let mut session = session(&["bob@b.example"]);
	assert_eq!(rcpt(&mut session, "bob@b.example"), REFUSED, "direct");
	assert_eq!(rcpt(&mut session, "robert@b.example"), REFUSED, "its own");
	assert!(rcpt(&mut session, "carol@a.example").starts_with("250 "));
}

#[test]
fn an_alias_reaches_every_address_of_a_denied_member() {
	let mut session = session(&["robert@b.example"]);
	assert_eq!(rcpt(&mut session, "team@a.example"), REFUSED, "the alias");
}

/// The events one closure wrote.
fn capture(f: impl FnOnce()) -> Vec<CapturedEvent> {
	keep_callsites_live();
	let capture = Capture::default();
	let events = capture.events.clone();
	let _guard =
		tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
	f();
	std::mem::take(&mut *events.lock().expect("capture"))
}

#[test]
fn the_refusal_names_the_account_by_its_pseudonym() {
	let events = capture(|| {
		let mut session = session(&["b.example"]);
		assert_eq!(rcpt(&mut session, "bob@b.example"), REFUSED);
	});
	let refusal = events
		.iter()
		.find(|event| {
			event
				.fields
				.get("message")
				.is_some_and(|text| text.starts_with("refused at RCPT"))
		})
		.expect("the refusal is logged");
	assert_eq!(
		refusal.fields.get("account"),
		Some(&crate::log_id::account("alice")),
		"{:?}",
		refusal.fields
	);
	assert!(
		refusal
			.fields
			.values()
			.all(|value| !value.contains("alice")),
		"the name is not in {:?}",
		refusal.fields
	);
	assert!(
		refusal.fields.values().all(|value| !value.contains("bob")),
		"the recipient's local part is not in {:?}",
		refusal.fields
	);
}

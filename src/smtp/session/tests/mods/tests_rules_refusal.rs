//! The per address rules at `RCPT TO`: the senders an account or an alias
//! accepts, and the recipients an account may write to.

use tracing_subscriber::layer::SubscriberExt;

use super::tests_basic::reply_code;
use super::*;
use crate::address_rules::AddressRules;
use crate::cli::trace::capture::{Capture, CapturedEvent, keep_callsites_live};

const NOT_ACCEPTED: &str = "550 5.7.1 sender not accepted for this recipient\r\n";

fn rules(
	allow_from: &[&str],
	deny_from: &[&str],
	allow_to: &[&str],
	deny_to: &[&str],
) -> AddressRules {
	let owned = |entries: &[&str]| entries.iter().map(|entry| entry.to_string()).collect();
	AddressRules {
		allow_from: owned(allow_from),
		deny_from: owned(deny_from),
		allow_to: owned(allow_to),
		deny_to: owned(deny_to),
	}
}

/// Three accounts and the alias `team@`, which delivers to alice and bob.
fn directory(
	accounts: Vec<(&str, AddressRules)>,
	aliases: Vec<(&str, AddressRules)>,
) -> Arc<Directory> {
	let team = crate::smtp::directory::AliasSpec {
		members: vec![
			"alice@example.org".to_string(),
			"bob@example.org".to_string(),
		],
		senders: Vec::new(),
		hidden: true,
		list_id: None,
	};
	let directory = Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			("bob@example.org".to_string(), "bob".to_string()),
			("carol@example.org".to_string(), "carol".to_string()),
		],
	)
	.with_aliases([("team@example.org".to_string(), team)])
	.with_rules(
		accounts
			.into_iter()
			.map(|(name, rules)| (name.to_string(), rules)),
		aliases
			.into_iter()
			.map(|(address, rules)| (address.to_string(), rules)),
	);
	Arc::new(directory)
}

/// A session of another server that has said `MAIL FROM:<sender>`.
fn remote(directory: Arc<Directory>, sender: &str) -> Session {
	let mut session = Session::new("mail.example.org").with_directory(directory);
	session.command_line("EHLO client.example.net");
	assert_eq!(
		reply_code(&session.command_line(&format!("MAIL FROM:<{sender}>"))),
		250
	);
	session
}

/// A session of `account`, signed in, that has said `MAIL FROM` with its own
/// address.
fn local(directory: Arc<Directory>, account: &str) -> Session {
	let mut session = Session::new("mail.example.org").with_directory(directory);
	session.mark_authenticated_for_test(account);
	session.command_line("EHLO client.example.org");
	assert_eq!(
		reply_code(&session.command_line(&format!("MAIL FROM:<{account}@example.org>"))),
		250
	);
	session
}

fn rcpt(session: &mut Session, recipient: &str) -> String {
	match session.command_line(&format!("RCPT TO:<{recipient}>")) {
		Action::Continue(reply) => reply.to_string(),
		_ => panic!("RCPT is answered, not collected"),
	}
}

#[test]
fn an_empty_list_allows_everybody() {
	let directory = directory(vec![("bob", AddressRules::default())], Vec::new());
	let mut session = remote(directory, "anyone@elsewhere.example");
	assert!(rcpt(&mut session, "bob@example.org").starts_with("250 "));
}

#[test]
fn a_sender_that_is_not_on_the_allow_list_is_refused_at_rcpt() {
	let directory = directory(
		vec![(
			"bob",
			rules(&["partner.example", "ceo@example.net"], &[], &[], &[]),
		)],
		Vec::new(),
	);
	let mut outsider = remote(directory.clone(), "anyone@elsewhere.example");
	assert_eq!(rcpt(&mut outsider, "bob@example.org"), NOT_ACCEPTED);
	// Another recipient of the same server is not bob's list.
	assert!(rcpt(&mut outsider, "carol@example.org").starts_with("250 "));
	let mut partner = remote(directory.clone(), "anyone@partner.example");
	assert!(rcpt(&mut partner, "bob@example.org").starts_with("250 "));
	let mut ceo = remote(directory, "ceo@example.net");
	assert!(rcpt(&mut ceo, "bob@example.org").starts_with("250 "));
}

#[test]
fn a_domain_entry_does_not_cover_its_subdomains_and_a_wildcard_does() {
	let directory = directory(
		vec![("bob", rules(&["partner.example"], &[], &[], &[]))],
		Vec::new(),
	);
	let mut sub = remote(directory, "x@mail.partner.example");
	assert_eq!(rcpt(&mut sub, "bob@example.org"), NOT_ACCEPTED);
	let directory = self::directory(
		vec![("bob", rules(&["*.partner.example"], &[], &[], &[]))],
		Vec::new(),
	);
	let mut sub = remote(directory, "x@mail.partner.example");
	assert!(rcpt(&mut sub, "bob@example.org").starts_with("250 "));
}

#[test]
fn a_deny_entry_wins_over_an_allow_entry() {
	let directory = directory(
		vec![(
			"bob",
			rules(&["partner.example"], &["bad@partner.example"], &[], &[]),
		)],
		Vec::new(),
	);
	let mut bad = remote(directory.clone(), "bad@partner.example");
	assert_eq!(rcpt(&mut bad, "bob@example.org"), NOT_ACCEPTED);
	let mut good = remote(directory, "good@partner.example");
	assert!(rcpt(&mut good, "bob@example.org").starts_with("250 "));
}

#[test]
fn the_null_sender_is_refused_by_a_non_empty_allow_list() {
	let directory = directory(
		vec![("bob", rules(&["partner.example"], &[], &[], &[]))],
		Vec::new(),
	);
	let mut bounce = remote(directory, "");
	assert_eq!(rcpt(&mut bounce, "bob@example.org"), NOT_ACCEPTED);
}

#[test]
fn the_lists_apply_to_a_local_sender_too() {
	let directory = directory(
		vec![("bob", rules(&["partner.example"], &[], &[], &[]))],
		Vec::new(),
	);
	let mut alice = local(directory.clone(), "alice");
	assert_eq!(rcpt(&mut alice, "bob@example.org"), NOT_ACCEPTED);
	// Carol has no list, and a local sender on bob's list gets through.
	assert!(rcpt(&mut alice, "carol@example.org").starts_with("250 "));
	let directory = self::directory(
		vec![("bob", rules(&["alice@example.org"], &[], &[], &[]))],
		Vec::new(),
	);
	let mut alice = local(directory, "alice");
	assert!(rcpt(&mut alice, "bob@example.org").starts_with("250 "));
}

#[test]
fn the_rules_of_an_alias_and_of_its_members_both_apply() {
	let directory = directory(
		vec![("bob", rules(&[], &["bad@partner.example"], &[], &[]))],
		vec![(
			"team@example.org",
			rules(&["partner.example"], &[], &[], &[]),
		)],
	);
	// The alias lets partner.example in, bob (a member) refuses one of them.
	let mut good = remote(directory.clone(), "good@partner.example");
	assert!(rcpt(&mut good, "team@example.org").starts_with("250 "));
	let mut bad = remote(directory.clone(), "bad@partner.example");
	assert_eq!(rcpt(&mut bad, "team@example.org"), NOT_ACCEPTED);
	// The alias refuses everybody else, whatever the members say.
	let mut other = remote(directory.clone(), "x@elsewhere.example");
	assert_eq!(rcpt(&mut other, "team@example.org"), NOT_ACCEPTED);
	// Mail addressed to the member directly is judged by the member only.
	let mut direct = remote(directory, "x@elsewhere.example");
	assert!(rcpt(&mut direct, "bob@example.org").starts_with("250 "));
}

#[test]
fn an_account_may_write_only_to_its_allow_to_list() {
	let directory = directory(
		vec![(
			"alice",
			rules(&[], &[], &["example.org", "partner@example.net"], &[]),
		)],
		Vec::new(),
	);
	let mut alice = local(directory, "alice");
	assert_eq!(
		rcpt(&mut alice, "stranger@elsewhere.example"),
		"550 5.7.1 sending to stranger@elsewhere.example is not allowed for this account\r\n"
	);
	assert!(rcpt(&mut alice, "partner@example.net").starts_with("250 "));
	assert!(rcpt(&mut alice, "bob@example.org").starts_with("250 "));
}

#[test]
fn a_deny_to_entry_refuses_the_recipient_and_its_subdomains_with_a_wildcard() {
	let directory = directory(
		vec![(
			"alice",
			rules(&[], &[], &[], &["*.blocked.example", "bob@example.org"]),
		)],
		Vec::new(),
	);
	let mut alice = local(directory, "alice");
	assert!(rcpt(&mut alice, "x@a.blocked.example").starts_with("550 5.7.1 sending to "));
	assert!(rcpt(&mut alice, "bob@example.org").starts_with("550 5.7.1 sending to "));
	assert!(rcpt(&mut alice, "carol@example.org").starts_with("250 "));
	assert!(rcpt(&mut alice, "x@blocked.example").starts_with("250 "));
}

#[test]
fn the_lists_of_an_account_about_recipients_do_not_judge_what_others_send_to_it() {
	let directory = directory(
		vec![(
			"bob",
			rules(&[], &[], &["nobody.example"], &["alice@example.org"]),
		)],
		Vec::new(),
	);
	let mut alice = local(directory, "alice");
	assert!(rcpt(&mut alice, "bob@example.org").starts_with("250 "));
}

#[test]
fn an_unknown_recipient_is_still_answered_as_unknown() {
	let directory = directory(
		vec![("bob", rules(&["partner.example"], &[], &[], &[]))],
		Vec::new(),
	);
	let mut outsider = remote(directory, "x@elsewhere.example");
	assert_eq!(
		rcpt(&mut outsider, "nobody@example.org"),
		"550 5.1.1 no such user\r\n"
	);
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
fn every_refusal_is_logged_with_the_pseudonym_and_no_name() {
	let directory = directory(
		vec![
			("alice", rules(&[], &[], &["example.org"], &[])),
			("bob", rules(&["partner.example"], &[], &[], &[])),
		],
		Vec::new(),
	);
	let events = capture(|| {
		let mut outsider = remote(directory.clone(), "x@elsewhere.example");
		assert_eq!(rcpt(&mut outsider, "bob@example.org"), NOT_ACCEPTED);
		let mut alice = local(directory.clone(), "alice");
		assert!(rcpt(&mut alice, "x@elsewhere.example").starts_with("550 "));
	});
	let refusals: Vec<&CapturedEvent> = events
		.iter()
		.filter(|event| {
			event
				.fields
				.get("message")
				.is_some_and(|text| text.starts_with("refused at RCPT"))
		})
		.collect();
	assert_eq!(refusals.len(), 2, "one line per refusal");
	for event in &refusals {
		assert_eq!(event.level, tracing::Level::INFO);
		assert!(
			event.fields.values().all(|value| {
				!value.contains("alice") && !value.contains("bob") && !value.contains('@')
			}),
			"no account name and no address in {:?}",
			event.fields
		);
	}
	let pseudonyms: Vec<&String> = refusals
		.iter()
		.filter_map(|event| event.fields.get("account"))
		.collect();
	assert!(pseudonyms.contains(&&crate::log_id::account("alice")));
	assert!(pseudonyms.contains(&&crate::log_id::account("bob")));
}

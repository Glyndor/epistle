//! The recorded ending of a local recipient: the reason it was refused is the
//! one the sender is told, and a copy kept in Junk is a delivery.

use std::sync::Arc;

use super::base::{message, records};
use crate::directory_store::DirectoryHandle;
use crate::evidence::MailClass;
use crate::evidence::record::{Entry, OutcomeKind};
use crate::evidence::service::EvidenceService;
use crate::smtp::directory::{AliasSpec, Directory};
use crate::smtp::sink::{MessageSink, Submission};
use crate::storage::{MessageCrypto, SplitDelivery};

fn accounts() -> Directory {
	Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			("bob@example.org".to_string(), "bob".to_string()),
		],
	)
}

/// A sink with evidence, where every account's mailbox is `quota` bytes.
fn sink(dir: &std::path::Path, directory: Directory, quota: u64) -> SplitDelivery {
	let service = Arc::new(
		EvidenceService::open(dir, Vec::new(), MessageCrypto::disabled()).expect("evidence"),
	);
	service.set_gate(None);
	SplitDelivery::new(dir, DirectoryHandle::new(directory))
		.expect("sink")
		.with_quota(quota)
		.with_evidence(service)
}

fn write_filter(dir: &std::path::Path, account: &str, script: &str) {
	let root = dir.join("accounts").join(account);
	std::fs::create_dir_all(&root).expect("account");
	std::fs::write(root.join("filter.sieve"), script).expect("filter");
}

fn outcomes(dir: &std::path::Path, recipient: &str) -> Vec<(OutcomeKind, Option<String>)> {
	records(dir)
		.into_iter()
		.filter_map(|record| match record.entry {
			Entry::Outcome(outcome) if outcome.recipient == recipient => {
				Some((outcome.result, outcome.reply))
			}
			_ => None,
		})
		.collect()
}

/// An alias whose members are a full mailbox and a rule that refuses: the
/// outcome of the alias carries the reason the sender is told of.
#[test]
fn an_alias_refused_by_a_rule_and_by_a_full_mailbox_records_the_rule() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_filter(dir.path(), "bob", "reject \"R\";");
	let directory = accounts().with_aliases([(
		"team@example.org".to_string(),
		AliasSpec {
			members: vec![
				"alice@example.org".to_string(),
				"bob@example.org".to_string(),
			],
			senders: Vec::new(),
			hidden: false,
			list_id: None,
		},
	)]);
	let split = sink(dir.path(), directory, 1);
	let mut msg = message(&["team@example.org"]);
	msg.sender_verified = true;

	split
		.submit(
			msg,
			uuid::Uuid::now_v7(),
			"notices",
			&Submission::of_class(MailClass::Transactional),
		)
		.expect("accepted");

	assert_eq!(
		outcomes(dir.path(), "team@example.org"),
		vec![(OutcomeKind::Bounced, Some("R".to_string()))]
	);
}

/// A rule refusal of a sender that cannot be answered keeps the message in
/// Junk, which is a delivery of the recipient.
#[test]
fn a_reject_kept_in_junk_for_an_unverified_sender_is_a_delivery() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_filter(dir.path(), "bob", "reject \"no\";");
	let split = sink(dir.path(), accounts(), u64::MAX);
	let mut msg = message(&["bob@example.org"]);
	msg.sender_verified = false;

	split
		.submit(
			msg,
			uuid::Uuid::now_v7(),
			"notices",
			&Submission::of_class(MailClass::Transactional),
		)
		.expect("accepted");

	assert_eq!(
		outcomes(dir.path(), "bob@example.org"),
		vec![(OutcomeKind::Delivered, None)]
	);
	let junk = dir.path().join("accounts/bob/folders/Junk/new");
	let kept = std::fs::read_dir(junk)
		.expect("junk")
		.flatten()
		.filter(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
		.count();
	assert_eq!(kept, 1, "one message file in Junk");
}

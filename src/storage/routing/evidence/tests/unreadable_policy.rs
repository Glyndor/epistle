//! A retention policy that cannot be read does not lower what a message is
//! kept as: the submission is refused for now, and kept in full once the
//! policy reads again.

use super::base::{message, records, sink, transactional};
use crate::evidence::MailClass;
use crate::evidence::policy::{Mode, Policy, Rule, Scope};
use crate::evidence::record::{Entry, RetentionMode};
use crate::smtp::sink::{MessageSink, SinkError};
use crate::storage::FsSpool;

const DAYS: u32 = 7 * 365;

fn full_for_notices() -> Policy {
	Policy {
		rules: vec![Rule {
			scope: Scope::Account("notices".into()),
			class: Some(MailClass::Transactional),
			account_id: None,
			mode: Mode::Full,
			days: DAYS,
		}],
	}
}

#[test]
fn unreadable_policy_does_not_downgrade_full_evidence() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, _) = sink(dir.path());
	let root = dir.path().join("evidence");
	crate::evidence::policy::save(&root, &full_for_notices()).expect("policy");

	std::fs::write(root.join("policy.json"), "{").expect("corrupt");
	let refused = split.submit(
		message(&["student@example.net"]),
		uuid::Uuid::now_v7(),
		"notices",
		&transactional(),
	);
	assert!(
		matches!(refused, Err(SinkError::EvidenceUnavailable(_))),
		"a message was accepted under a rule lesser than the one in the policy"
	);
	let spool = FsSpool::open(dir.path()).expect("spool");
	assert!(spool.list().expect("list").is_empty(), "queued anyway");
	assert!(records(dir.path()).is_empty(), "recorded anyway");

	crate::evidence::policy::save(&root, &full_for_notices()).expect("repair");
	let id = uuid::Uuid::now_v7();
	split
		.submit(
			message(&["student@example.net"]),
			id,
			"notices",
			&transactional(),
		)
		.expect("accepted once the policy reads again");
	let kept = records(dir.path())
		.into_iter()
		.find_map(|record| match record.entry {
			Entry::Accepted(accepted) => Some(accepted.retention),
			_ => None,
		})
		.expect("the acceptance is on record");
	assert_eq!((kept.mode, kept.days), (RetentionMode::Full, DAYS));
	let day = crate::evidence::day::Day::of_epoch(crate::storage::delivery_log::now_epoch());
	assert!(
		root.join("messages")
			.join(day.name())
			.join(DAYS.to_string())
			.join(format!("{id}.eml"))
			.is_file(),
		"the complete copy the rule promises was not kept"
	);
}

#[test]
fn an_unreadable_policy_refuses_personal_mail_too_while_it_lasts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, _) = sink(dir.path());
	let root = dir.path().join("evidence");
	crate::evidence::policy::save(&root, &Policy::default()).expect("policy");
	std::fs::write(root.join("policy.json"), "{").expect("corrupt");
	let refused = split.submit(
		message(&["friend@example.net"]),
		uuid::Uuid::now_v7(),
		"notices",
		&crate::smtp::sink::Submission::default(),
	);
	assert!(matches!(refused, Err(SinkError::EvidenceUnavailable(_))));
}

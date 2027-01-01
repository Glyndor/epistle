//! A set aside copy of a moved account: its messages are handed in once, and a
//! refused sync of the hand in keeps the copy until the next pass.

use std::path::{Path, PathBuf};

use super::*;
use crate::util::path_component::{StateFile, state_file};

/// A set aside copy of `alice` holding one message, and that message's name.
fn aside_with_mail(data: &Path, alice: &(String, AccountId)) -> (PathBuf, String) {
	let aside = data.join("accounts").join(BY_ID).join(format!(
		"{}.aside-{}",
		alice.1,
		uuid::Uuid::now_v7()
	));
	let waiting = uuid::Uuid::now_v7().to_string();
	put(&aside, &waiting);
	write_record(&aside, "alice").expect("record");
	(aside, waiting)
}

/// The mod-sequence counter of the messages directory `messages`, as
/// `read_counter` reads it: 1 when there is none.
fn counter(messages: &Path) -> u64 {
	std::fs::read_to_string(state_file(messages, StateFile::ModseqCounter).expect("counter path"))
		.ok()
		.and_then(|text| text.trim().parse().ok())
		.unwrap_or(1)
}

/// Plant the mod-sequence counter of `messages` at `value`.
fn plant_counter(messages: &Path, value: u64) {
	std::fs::write(
		state_file(messages, StateFile::ModseqCounter).expect("counter path"),
		value.to_string(),
	)
	.expect("plant the counter");
}

/// The names of the messages in `dir`.
fn eml_names(dir: &Path) -> Vec<String> {
	std::fs::read_dir(dir)
		.expect("messages")
		.flatten()
		.map(|entry| entry.file_name().to_string_lossy().into_owned())
		.filter(|name| name.ends_with(".eml"))
		.collect()
}

/// How many messages of `dir` are named `text`.
fn copies_of(dir: &Path, text: &str) -> usize {
	let name = format!("{text}.eml");
	eml_names(dir)
		.iter()
		.filter(|found| **found == name)
		.count()
}

#[test]
fn a_refused_sync_keeps_the_set_aside_copy_and_the_next_start_delivers_once() {
	let (_guard, data) = published(&["alice"]);
	let alice = holder("alice");
	adopt(&data, std::slice::from_ref(&alice)).expect("move");
	let inbox = folder_of(&data, alice.1).join("new");
	let (aside, waiting) = aside_with_mail(&data, &alice);
	plant_counter(&inbox, 10);

	super::super::aside::FAIL_SYNC.with(|fail| fail.set(true));
	let first = super::super::aside::redeliver(&data, &mut || false);
	super::super::aside::FAIL_SYNC.with(|fail| fail.set(false));
	first.expect("a refused sync is logged and the start goes on");
	// The copy is not removed while the deliveries are not durable.
	assert!(aside.is_dir(), "the copy was removed before its sync");
	assert_eq!(asides_under(&data), 1);
	assert!(
		counter(&inbox) >= 10,
		"a refused pass lowered the counter to {}",
		counter(&inbox)
	);

	super::super::aside::redeliver(&data, &mut || false).expect("next start");
	assert_eq!(
		read(&data, "alice", &waiting).as_deref(),
		Some(waiting.as_str())
	);
	assert_eq!(asides_under(&data), 0);
	assert_eq!(
		copies_of(&inbox, &waiting),
		1,
		"the message is not there once"
	);
	assert_eq!(
		copies_of(&inbox, "alice"),
		1,
		"alice's own message is not there once"
	);
	assert!(
		counter(&inbox) > 10,
		"the counter did not advance past 10: {}",
		counter(&inbox)
	);
}

#[test]
fn a_normal_pass_removes_the_copy_and_never_lowers_the_counter() {
	let (_guard, data) = published(&["alice"]);
	let alice = holder("alice");
	adopt(&data, std::slice::from_ref(&alice)).expect("move");
	let inbox = folder_of(&data, alice.1).join("new");
	let (aside, waiting) = aside_with_mail(&data, &alice);
	plant_counter(&inbox, 10);

	super::super::aside::redeliver(&data, &mut || false).expect("start");
	assert!(!aside.exists(), "the copy stays after a normal pass");
	assert_eq!(
		read(&data, "alice", &waiting).as_deref(),
		Some(waiting.as_str())
	);
	assert!(
		counter(&inbox) > 10,
		"the counter did not advance past 10: {}",
		counter(&inbox)
	);
}

#[test]
fn a_refused_sync_over_two_mailboxes_hands_in_each_message_once_and_removes_the_copy() {
	let (_guard, data) = published(&["alice"]);
	let alice = holder("alice");
	adopt(&data, std::slice::from_ref(&alice)).expect("move");
	let folder = folder_of(&data, alice.1);
	let (aside, waiting) = aside_with_mail(&data, &alice);
	let filed = uuid::Uuid::now_v7().to_string();
	put(&aside.join("folders/Work"), &filed);

	super::super::aside::FAIL_SYNC.with(|fail| fail.set(true));
	let first = super::super::aside::redeliver(&data, &mut || false);
	super::super::aside::FAIL_SYNC.with(|fail| fail.set(false));
	first.expect("a refused sync is logged and the start goes on");
	assert!(aside.is_dir(), "the copy was removed before its sync");

	super::super::aside::redeliver(&data, &mut || false).expect("next start");
	assert!(!aside.exists(), "the copy stays after the next pass");
	assert_eq!(asides_under(&data), 0);
	let inbox = folder.join("new");
	assert_eq!(
		copies_of(&inbox, &waiting),
		1,
		"the inbox message is not there once"
	);
	assert_eq!(
		copies_of(&inbox, "alice"),
		1,
		"alice's own message is not there once"
	);
	assert_eq!(
		copies_of(&folder.join("folders/Work/new"), &filed),
		1,
		"the other mailbox's message is not there once"
	);
}

//! Tests for the work `accepts` does on one subject.

use super::SubjectPass;
use crate::antispam::subjectpass::{scan_text, take_issued, take_scans};

const SENDER: &str = "alice@example.org";
const RECIPIENT: &str = "bob@example.org";
const DAY: u64 = 20_000;

fn pass() -> SubjectPass {
	SubjectPass::with_key([7; 32])
}

#[test]
fn a_subject_of_many_candidates_costs_at_most_two_signatures_per_recipient() {
	let pass = pass();
	let subject = "EP-AAAAAAAAAAAA ".repeat(100_000);
	take_issued();
	assert!(!pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
	let issued = take_issued();
	assert!(issued <= 2, "{issued} token signatures for one recipient");
}

#[test]
fn a_token_past_the_first_4_kib_of_the_subject_is_not_read() {
	let pass = pass();
	let token = pass.issue(SENDER, RECIPIENT, DAY);
	let subject = format!("{}{token}", " ".repeat(4096));
	assert!(!pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
}

#[test]
fn a_token_that_is_the_eighth_candidate_is_accepted() {
	let pass = pass();
	let token = pass.issue(SENDER, RECIPIENT, DAY);
	let subject = format!("{}{token}", "EP-AAAAAAAAAAAA ".repeat(7));
	assert!(pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
}

#[test]
fn a_token_after_eight_candidates_is_not_read() {
	let pass = pass();
	let token = pass.issue(SENDER, RECIPIENT, DAY);
	let subject = format!("{}{token}", "EP-AAAAAAAAAAAA ".repeat(8));
	assert!(!pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
}

/// An encoded word whose raw form crosses the 4 KiB mark is decoded before the
/// mark is applied, so the token it carries is read.
#[test]
fn a_token_in_an_encoded_word_that_crosses_the_4_kib_mark_is_read() {
	let pass = pass();
	let token = pass.issue(SENDER, RECIPIENT, DAY);
	let subject = format!("{}=?utf-8?Q?{token}?=", " ".repeat(4080));
	assert!(pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
}

/// A Subject of a megabyte is decoded within a bound: a token past the bound
/// is not read, and one before it is, with the rest of the megabyte after it.
#[test]
fn a_subject_of_a_megabyte_is_read_within_its_bound() {
	let pass = pass();
	let token = pass.issue(SENDER, RECIPIENT, DAY);
	let subject = format!("{}{token}", " ".repeat(1024 * 1024));
	assert!(!pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
	let subject = format!("{token}{}", " ".repeat(1024 * 1024));
	assert!(pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
}

/// A message is scanned once, so a Subject of a megabyte is decoded one time
/// however many recipients the message has.
#[test]
fn a_subject_is_scanned_once_for_all_the_recipients_of_a_message() {
	let pass = pass();
	let subject = "EP-AAAAAAAAAAAA ".repeat(70_000);
	take_scans();
	let scan = scan_text(Some(&subject));
	for n in 0..100 {
		let recipient = format!("user{n}@example.org");
		assert!(!pass.accepts(&scan, SENDER, &recipient, DAY));
	}
	assert_eq!(take_scans(), 1);
}

/// A prefix inside a longer word does not use up a candidate place: eight
/// decoys in `DEEP-` leave the token that follows them readable.
#[test]
fn decoys_inside_longer_words_do_not_use_up_the_candidates() {
	let pass = pass();
	let token = pass.issue(SENDER, RECIPIENT, DAY);
	let subject = format!("{}{token}", "DEEP-DIVE ".repeat(8));
	assert!(pass.accepts_subject(Some(&subject), SENDER, RECIPIENT, DAY));
}

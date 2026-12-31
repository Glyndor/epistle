//! What a pass holds in memory, told by counting the decoded texts it makes.

use super::frame::Payload;
use super::indexer::drain_account;
use super::pass_tests::{ACCOUNT, WORD, account_root, append, crypto, data_dir};
use super::payload::{counts, payload_for};
use super::*;

use crate::imap::mailbox;

fn counted() -> (usize, usize) {
	(counts::PEAK.replace(0), counts::MADE.replace(0))
}

#[test]
fn a_pass_holds_one_decoded_text_at_a_time() {
	let (_dir, data) = data_dir();
	for _ in 0..3 {
		append(&data, "INBOX", WORD);
	}
	counted();
	// The first pass builds the index, the second one reads the queue.
	drain_account(&data, ACCOUNT, &crypto(), false).expect("build");
	// Six texts for three messages: the build reads them, and the queue,
	// which named them before there was an index, reads them again.
	assert_eq!(counted(), (1, 6));
	for _ in 0..3 {
		append(&data, "INBOX", WORD);
	}
	drain_account(&data, ACCOUNT, &crypto(), false).expect("queue");
	assert_eq!(counted(), (1, 3));
}

#[test]
fn a_stored_file_past_the_bound_is_not_decoded_and_stays_a_candidate() {
	let (_dir, data) = data_dir();
	drain_account(&data, ACCOUNT, &crypto(), false).expect("build");
	let raw = format!(
		"Subject: big\r\n\r\n{WORD} {}\r\n",
		"x".repeat(MAX_INDEXED_BYTES)
	);
	let id =
		mailbox::append(&data, ACCOUNT, "INBOX", &[], raw.as_bytes(), &crypto()).expect("append");
	counted();
	drain_account(&data, ACCOUNT, &crypto(), false).expect("queue");
	assert_eq!(counted(), (0, 0));
	let root = account_root(&data);
	let found = query::text_candidates(&root, &crypto(), &["a word in no message"]);
	assert!(found.expect("index").contains(&id));
}

#[test]
fn a_text_that_grows_past_the_bound_when_folded_has_no_filter() {
	let key = hmac::Key::new(hmac::HMAC_SHA256, &[7u8; 32]);
	let id = Uuid::new_v4();
	// Three bytes that fold into eighteen characters.
	let grows = "\u{fdfa}".repeat(100_000);
	assert!(grows.len() < MAX_INDEXED_BYTES);
	assert!(matches!(
		payload_for(id, &grows, &key),
		Payload::Always { .. }
	));
	let fits = "\u{fdfa}".repeat(1_000);
	assert!(matches!(
		payload_for(id, &fits, &key),
		Payload::Indexed { .. }
	));
}

//! The credential mark and the app password label a signed-in session holds.

use super::*;
use crate::config::Protocol;

/// What `account` holds in `directory` for a sign-in through IMAPS.
fn signed(directory: &Directory, account: &str) -> SignedIn {
	directory.signed_in(account, Protocol::Imaps)
}

#[test]
fn a_credential_mark_is_read_without_regard_to_letter_case() {
	let directory = Directory::default().with_credential_marks([("Alice".to_string(), 3)]);
	let signed_in = signed(&directory, "alice");
	assert!(directory.session_is_current("ALICE", signed_in));
	let changed = directory.with_credential_marks([("alice".to_string(), 4)]);
	assert!(!changed.session_is_current("ALICE", signed_in));
}

#[test]
fn a_session_signed_in_without_a_mark_ends_when_one_appears() {
	let directory = Directory::default();
	let signed_in = signed(&directory, "alice");
	assert!(directory.session_is_current("alice", signed_in));
	let marked = directory.with_credential_marks([("alice".to_string(), 5)]);
	assert!(!marked.session_is_current("alice", signed_in));
}

#[test]
fn an_app_password_label_that_does_not_exist_holds_no_session() {
	let directory = Directory::default();
	let signed_in = directory.signed_in_with("alice", Protocol::Imaps, Some("tablet"));
	assert!(!directory.session_is_current("alice", signed_in));
}

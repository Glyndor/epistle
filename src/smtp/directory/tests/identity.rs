//! The one comparison a signed-in session makes before it goes on.

use super::*;
use crate::directory_store::AccountId;

#[test]
fn account_ids_are_resolved_case_insensitively_for_live_accounts() {
	let id = AccountId::new();
	let directory = Directory::default().with_account_ids([("Alice".to_string(), id)]);
	assert_eq!(directory.account_id("ALICE"), Some(id));
	assert!(directory.session_is_current("alice", Some(id)));
}

#[test]
fn a_session_is_current_only_for_the_account_that_signed_in() {
	let id = AccountId::new();
	let directory = Directory::default().with_account_ids([("alice".to_string(), id)]);
	assert!(directory.session_is_current("Alice", Some(id)));
	// Another account under the name, or none.
	assert!(!directory.session_is_current("alice", Some(AccountId::new())));
	assert!(!Directory::default().session_is_current("alice", Some(id)));
	assert!(!directory.session_is_current("alice", None));
	let disabled = directory.with_disabled(["alice".to_string()]);
	assert!(!disabled.session_is_current("alice", Some(id)));
}

#[test]
fn an_account_of_an_external_directory_holds_no_identifier_and_goes_on() {
	assert!(Directory::default().session_is_current("carol", None));
}

#[test]
fn an_account_waiting_for_a_credential_reset_is_not_current() {
	let id = AccountId::new();
	let directory = Directory::default().with_account_ids([("alice".to_string(), id)]);
	assert!(directory.session_is_current("alice", Some(id)));
	let reset = directory.with_credential_reset(["alice".to_string()]);
	assert!(!reset.session_is_current("alice", Some(id)));
	assert!(!reset.session_is_current("Alice", Some(id)));
}

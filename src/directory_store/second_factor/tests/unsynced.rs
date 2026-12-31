//! A change that is in place but could not be made durable is in force: the
//! new recovery codes are handed over, with the warning.

use super::*;
use crate::directory_store::issue_recovery_codes;
use crate::storage::FAIL_DIR_SYNC_OF;

#[test]
fn an_activation_whose_accounts_write_was_not_synced_answers_the_codes_in_force() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	FAIL_DIR_SYNC_OF.with(|fail| fail.set(Some("accounts.toml")));

	let new = store
		.activate_totp_if(
			"bob",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("in force");

	assert!(new.unsynced.is_some(), "the warning");
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	assert!(signs_in(&store, &new.codes[0], Protocol::Imaps));
	assert!(signs_in(&open(dir.path()), &new.codes[1], Protocol::Imaps));
}

#[test]
fn new_codes_whose_write_was_not_synced_replace_the_old_ones_and_are_answered() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let old = store
		.activate_totp_if(
			"bob",
			secret(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate")
		.codes;
	FAIL_DIR_SYNC_OF.with(|fail| fail.set(Some(crate::directory_store::SECOND_FACTOR_FILE)));

	let new = store
		.replace_recovery_codes_if("bob", issue_recovery_codes().expect("codes"), |_| true)
		.expect("in force");

	assert!(new.unsynced.is_some(), "the warning");
	assert!(!signs_in(&store, &old[0], Protocol::Imaps));
	assert!(signs_in(&store, &new.codes[0], Protocol::Imaps));
}

/// A spend whose write was renamed into place but could not be made durable
/// is a spend that stands: the code is gone from the records, so the sign-in
/// is admitted and the code does not open the account a second time.
#[test]
fn a_recovery_code_spent_by_a_write_that_could_not_be_made_durable_is_spent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	let codes = store
		.activate_totp_if(
			"bob",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate")
		.codes;
	crate::storage::FAIL_DIR_SYNC_OF
		.with(|fail| fail.set(Some(crate::directory_store::SECOND_FACTOR_FILE)));

	assert!(signs_in(&store, &codes[0], Protocol::Imaps));
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((9, 1)));
	assert!(
		!signs_in(&store, &codes[0], Protocol::Imaps),
		"the code was spent"
	);
}

/// The same for a time step: the step is spent, so the same code does not
/// open the account again.
#[test]
fn a_time_step_spent_by_a_write_that_could_not_be_made_durable_is_spent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	store
		.activate_totp_if(
			"bob",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");
	let code = code(&secret, 0);
	crate::storage::FAIL_DIR_SYNC_OF
		.with(|fail| fail.set(Some(crate::directory_store::SECOND_FACTOR_FILE)));

	assert!(signs_in(&store, &code, Protocol::Imaps));
	assert!(
		!signs_in(&store, &code, Protocol::Imaps),
		"the step was spent"
	);
}

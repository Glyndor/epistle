//! What an activation and a replacement of codes leave behind.

use super::*;
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::directory_store::{StoreError, issue_recovery_codes};
use crate::storage::FsSpool;

#[test]
fn the_code_that_confirms_an_activation_and_the_one_before_it_are_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	let key = crate::totp::decode_base32_secret(&secret).expect("base32");
	let step = crate::limits::epoch_now() / 30;
	let at = |step: u64| format!("{:06}", crate::totp::totp(&key, step * 30));

	store
		.activate_totp_if(
			"bob",
			secret.clone(),
			step,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");

	for protocol in [Protocol::Imaps, Protocol::Submission] {
		assert!(!signs_in(&store, &at(step), protocol), "step S");
		assert!(!signs_in(&store, &at(step - 1), protocol), "step S-1");
	}
	assert!(signs_in(&store, &at(step + 1), Protocol::Imaps), "step S+1");
}

#[test]
fn an_activation_whose_accounts_write_fails_can_be_retried_with_the_same_step() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	let step = crate::limits::epoch_now() / 30;
	let accounts = dir.path().join("accounts.toml");
	let kept = dir.path().join("accounts.toml.kept");
	let records = dir.path().join(super::super::FILE_NAME);
	let failed = issue_recovery_codes().expect("codes");
	let failed_codes = failed.codes.clone();
	assert!(!records.exists(), "the attempt writes the first records");

	// Asked between the read of the accounts file and its write: a directory
	// in its place makes that write fail and leaves the records writable.
	let result = store.activate_totp_if("bob", secret.clone(), step, failed, |_| {
		std::fs::rename(&accounts, &kept).expect("move aside");
		std::fs::create_dir(&accounts).expect("block");
		true
	});

	assert!(matches!(result, Err(StoreError::Io(_))));
	std::fs::remove_dir(&accounts).expect("unblock");
	std::fs::rename(&kept, &accounts).expect("put back");
	assert!(records.exists(), "the records were written");
	let ledger = store.factor_ledger();
	assert_eq!(ledger.codes(&secret).expect("read"), None);
	assert!(ledger.is_fresh(&secret, step).expect("read"), "step kept");

	let codes = store
		.activate_totp_if(
			"bob",
			secret.clone(),
			step,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("retry")
		.codes;

	for code in &failed_codes {
		assert!(!signs_in(&store, code, Protocol::Imaps), "a failed code");
	}
	assert!(signs_in(&store, &codes[0], Protocol::Imaps), "a new code");
}

#[tokio::test]
async fn recovery_codes_are_not_replaced_while_a_removal_is_pending() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let secret = secret();
	store
		.activate_totp_if(
			"bob",
			secret,
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");
	// The suppression list is opened after the account is reserved.
	let blocker = dir.path().join("suppression");
	std::fs::write(&blocker, b"not a directory").expect("block");
	let stopped = remove_account(&store, &spool, dir.path(), "bob", QueuePolicy::Drain, None).await;
	assert!(stopped.is_err(), "{stopped:?}");
	assert!(store.dynamic("bob").is_some(), "the account stays");
	let records = dir.path().join(super::super::FILE_NAME);
	let before = std::fs::read(&records).expect("records");
	let issued = issue_recovery_codes().expect("codes");
	let refused = issued.codes.clone();

	let result = store.replace_recovery_codes_if("bob", issued, |_| true);

	assert!(matches!(result, Err(StoreError::NotFound(_))));
	assert_eq!(std::fs::read(&records).expect("records"), before);
	std::fs::remove_file(&blocker).expect("unblock");
	remove_account(&store, &spool, dir.path(), "bob", QueuePolicy::Drain, None)
		.await
		.expect("remove");
	for code in &refused {
		assert!(!signs_in(&store, code, Protocol::Imaps), "a refused code");
	}
}

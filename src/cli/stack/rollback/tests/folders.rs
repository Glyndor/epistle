//! Tests for the account folders a rollback gives back to their names.

use std::time::Duration;

use crate::directory_store::account_layout::adopt;
use crate::directory_store::{AccountStore, DynamicAccount};

#[test]
fn a_folder_left_under_its_identifier_stops_the_rollback_until_a_second_run() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = AccountStore::open(
		&data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	for name in ["alice", "bob"] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: "$argon2id$placeholder".to_string(),
				..DynamicAccount::default()
			})
			.expect("add");
		let inbox = data.join("accounts").join(name).join("new");
		std::fs::create_dir_all(&inbox).expect("inbox");
		std::fs::write(inbox.join("m.eml"), name).expect("message");
	}
	let accounts = store.accounts_with_ids();
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	drop(store);
	// A link that is missing is made under the lock of its account.
	std::fs::remove_file(data.join("accounts/alice")).expect("unlink");
	let lock = crate::smtp::quota::delivery_lock_for(&data, "alice");
	let held = lock.lock().expect("lock");

	// The older release is put in place only when this returns no error.
	let error =
		super::super::run::prepare_account_folders_within(&data, Duration::from_millis(100))
			.expect_err("a folder is left");

	assert!(error.contains("1 account(s)"), "{error}");
	assert!(error.contains(&crate::log_id::account("alice")), "{error}");
	assert!(!error.contains("alice"), "{error}");
	assert!(error.contains("Run the rollback again"), "{error}");
	assert!(data.join("accounts/by-id").is_dir());
	assert!(data.join("accounts/bob/new/m.eml").is_file());
	drop(held);

	super::super::run::prepare_account_folders(&data).expect("second run");

	assert!(!data.join("accounts/by-id").exists());
	for name in ["alice", "bob"] {
		let at = data.join("accounts").join(name);
		assert!(std::fs::symlink_metadata(&at).expect("folder").is_dir());
		assert!(at.join("new/m.eml").is_file());
	}
}

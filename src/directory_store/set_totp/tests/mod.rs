#[allow(unused_imports)]
pub use super::*;

pub(super) mod rotation;
pub(super) mod totp_at_rest;

use crate::config::Protocol;
use crate::directory_store::{AccountStore, DynamicAccount, issue_recovery_codes};
use crate::smtp::auth::tests::base::{fixture_password, hash};
use crate::test_support::fixtures;

/// Removing one of two accounts that share a secret keeps the records the
/// other one still uses: its codes and its accepted step.
#[test]
fn removing_one_of_two_accounts_with_one_secret_keeps_the_others_records() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	for name in ["alice", "bob"] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: hash(fixture_password()),
				..DynamicAccount::default()
			})
			.expect("add account");
	}
	let secret = crate::totp::encode_base32(&fixtures::bytes::<20>());
	let codes = store
		.activate_totp_if(
			"alice",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate alice")
		.codes;
	store
		.set_totp("bob", Some(secret.clone()))
		.expect("bob shares the secret");
	store
		.set_totp("alice", None)
		.expect("remove alice's factor");

	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	let typed = format!("{}{}", fixture_password(), codes[0]);
	assert!(
		store
			.handle()
			.current()
			.authenticate("bob", &typed, Protocol::Imaps)
			.is_some()
	);
	assert!(!store.factor_ledger().is_fresh(&secret, 1).expect("read"));
}

/// Removing an account through the removal path keeps the records of the
/// other account that still uses its secret.
#[test]
fn forgetting_a_removed_account_keeps_the_records_of_the_other_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	for name in ["alice", "bob"] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: hash(fixture_password()),
				..DynamicAccount::default()
			})
			.expect("add account");
	}
	let secret = crate::totp::encode_base32(&fixtures::bytes::<20>());
	let codes = store
		.activate_totp_if(
			"alice",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate alice")
		.codes;
	store
		.set_totp("bob", Some(secret.clone()))
		.expect("bob shares the secret");
	let id = store.dynamic("alice").and_then(|account| account.id);
	let stored = store
		.dynamic("alice")
		.and_then(|account| account.totp_secret);
	store.remove("alice").expect("remove alice");
	store
		.forget_second_factor("alice", id, stored.as_deref())
		.expect("forget alice's second factor");

	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	let typed = format!("{}{}", fixture_password(), codes[0]);
	assert!(
		store
			.handle()
			.current()
			.authenticate("bob", &typed, Protocol::Imaps)
			.is_some()
	);
	assert!(!store.factor_ledger().is_fresh(&secret, 1).expect("read"));
}

/// Replacing the secret of one account keeps the records of the old secret
/// while another account still holds it.
#[test]
fn replacing_a_secret_keeps_the_records_of_the_old_one_while_another_holds_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	for name in ["bob", "carol"] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: hash(fixture_password()),
				..DynamicAccount::default()
			})
			.expect("add account");
	}
	let old = crate::totp::encode_base32(&fixtures::bytes::<20>());
	let new = crate::totp::encode_base32(&fixtures::bytes::<21>());
	store
		.set_totp("bob", Some(old.clone()))
		.expect("bob takes the old secret");
	store
		.set_totp("carol", Some(old.clone()))
		.expect("carol shares the old secret");
	assert!(
		store
			.factor_ledger()
			.spend_step(&old, 1)
			.expect("spend step")
	);
	assert!(!store.factor_ledger().is_fresh(&old, 1).expect("read"));

	store
		.set_totp("bob", Some(new))
		.expect("bob replaces the old secret");

	assert!(!store.factor_ledger().is_fresh(&old, 1).expect("read"));
}

#[test]
fn a_replaced_secret_that_the_changed_account_holds_again_keeps_its_records() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add account");
	let old = crate::totp::encode_base32(&fixtures::bytes::<20>());
	store
		.set_totp("bob", Some(old.clone()))
		.expect("bob takes the old secret");
	assert!(
		store
			.factor_ledger()
			.spend_step(&old, 1)
			.expect("spend step")
	);

	// Bob holds `old` in accounts.toml when the replacement is forgotten.
	store
		.forget_replaced(&old)
		.expect("forget the replaced secret");

	assert!(!store.factor_ledger().is_fresh(&old, 1).expect("read"));
}

#[test]
fn a_replaced_secret_that_no_account_holds_any_more_loses_its_records() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add account");
	let old = crate::totp::encode_base32(&fixtures::bytes::<20>());
	let new = crate::totp::encode_base32(&fixtures::bytes::<21>());
	store
		.set_totp("bob", Some(old.clone()))
		.expect("bob takes the old secret");
	assert!(
		store
			.factor_ledger()
			.spend_step(&old, 1)
			.expect("spend step")
	);

	store
		.set_totp("bob", Some(new))
		.expect("bob replaces the old secret");

	assert!(store.factor_ledger().is_fresh(&old, 1).expect("read"));
}

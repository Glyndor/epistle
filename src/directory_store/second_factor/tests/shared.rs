//! Two accounts that share a second factor, and a removal made through a
//! second store that the first one has not reloaded.

use super::*;
use crate::directory_store::issue_recovery_codes;

/// Removing `bob` through another store keeps the records of the secret that
/// `carol` still uses, though the first store's copy of the file has no `carol`.
#[test]
fn a_removal_seen_by_a_stale_store_keeps_the_secret_another_account_uses() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = store_with_bob(dir.path());
	let secret = secret();
	first
		.activate_totp_if(
			"bob",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate bob");
	let id = first.account_id("bob");
	let stored = first.dynamic("bob").and_then(|account| account.totp_secret);
	let sibling = open(dir.path());
	sibling
		.add(DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add carol");
	sibling
		.set_totp("carol", Some(secret.clone()))
		.expect("carol shares the secret");
	sibling.remove("bob").expect("remove bob");

	first
		.forget_second_factor("bob", id, stored.as_deref())
		.expect("forget bob's second factor");

	let reopened = open(dir.path());
	assert!(!reopened.factor_ledger().is_fresh(&secret, 1).expect("read"));
	let carol = reopened.dynamic("carol").expect("carol kept");
	assert_eq!(carol.totp_secret.as_deref(), Some(secret.as_str()));
}

/// A removed account that had no identifier does not count the living `bob`,
/// which holds the name with an identifier and the same secret: its records stay.
#[test]
fn a_removal_without_an_identifier_keeps_the_secret_of_a_living_account_with_the_name() {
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
		.expect("activate bob");
	let stored = store.dynamic("bob").and_then(|account| account.totp_secret);

	store
		.forget_second_factor("bob", None, stored.as_deref())
		.expect("forget the second factor of the removed bob");

	assert!(!store.factor_ledger().is_fresh(&secret, 1).expect("read"));
}

/// Without any account that holds the name, the records of the removed account
/// without an identifier are forgotten.
#[test]
fn a_removal_without_an_identifier_and_no_living_holder_forgets_the_secret() {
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
		.expect("activate bob");
	let stored = store.dynamic("bob").and_then(|account| account.totp_secret);
	store.remove("bob").expect("remove bob");

	store
		.forget_second_factor("bob", None, stored.as_deref())
		.expect("forget the second factor of the removed bob");

	assert!(store.factor_ledger().is_fresh(&secret, 1).expect("read"));
}

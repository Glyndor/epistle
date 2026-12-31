//! A reset drops the second-factor records of the secret only when no other
//! account keeps that secret: the records serve every account holding it.

use super::fixture::*;
use crate::directory_store::{AccountStore, DynamicAccount, issue_recovery_codes};
use crate::smtp::auth::tests::base::{fixture_password, hash};

/// Two accounts, the second factor of [`WITH_FACTOR`] in force with its
/// recovery codes.
fn two_accounts() -> (tempfile::TempDir, AccountStore, String) {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	for name in [WITH_FACTOR, WITHOUT_FACTOR] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: hash(fixture_password()),
				..DynamicAccount::default()
			})
			.expect("add account");
	}
	let secret = totp_secret();
	store
		.activate_totp_if(
			WITH_FACTOR,
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate alice");
	(dir, store, secret)
}

#[test]
fn resetting_one_of_two_accounts_with_one_secret_keeps_the_others_records() {
	let (_dir, store, secret) = two_accounts();
	store
		.set_totp(WITHOUT_FACTOR, Some(secret.clone()))
		.expect("bob shares the secret");

	store
		.reset_credentials(&targets(&store, &[WITH_FACTOR]), &placeholder())
		.expect("reset alice");

	assert_eq!(
		store.recovery_codes(WITHOUT_FACTOR).expect("read"),
		Some((10, 0)),
		"bob lost the codes of the secret he still holds"
	);
	assert!(
		!store.factor_ledger().is_fresh(&secret, 1).expect("read"),
		"bob lost the accepted step of the secret he still holds"
	);
}

#[test]
fn the_cleanup_goes_by_who_holds_the_secret_after_the_reset() {
	for holder in [WITHOUT_FACTOR, WITH_FACTOR] {
		let (dir, store, secret) = two_accounts();
		let open = || {
			AccountStore::open(
				dir.path(),
				vec!["example.org".to_string()],
				Default::default(),
				Vec::new(),
			)
			.expect("another store")
		};
		let mut taken = None;
		store
			.mutate_store(|file| {
				for account in &mut file.accounts {
					if account.name == WITH_FACTOR {
						taken = account.totp_secret.take();
					}
				}
				Ok(())
			})
			.expect("the write of the reset");
		open()
			.set_totp(holder, Some(secret.clone()))
			.expect("the secret is given again");

		store.forget_factor(&taken.expect("the stored secret"));

		assert_eq!(
			open().recovery_codes(holder).expect("read"),
			Some((10, 0)),
			"{holder} holds the secret and keeps its codes"
		);
		assert!(
			!store.factor_ledger().is_fresh(&secret, 1).expect("read"),
			"{holder} holds the secret and keeps its accepted step"
		);
	}
}

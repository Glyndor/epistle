//! Removing an account removes what was kept beside its second factor.

use crate::directory_store::removal::{QueuePolicy, remove_account};

use super::base::{DOMAIN, add_account, store_and_spool};

#[tokio::test]
async fn removing_an_account_drops_the_records_of_its_second_factor() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	let secrets = [("alice", "JBSWY3DPEHPK3PXP"), ("bob", "KRSXG5DSNFXGOIDB")];
	for (name, secret) in secrets {
		add_account(&store, name, &format!("{name}@{DOMAIN}"));
		store
			.set_totp(name, Some(secret.to_string()))
			.expect("enrol");
		store
			.begin_totp(name, secret, "marker".to_string(), None)
			.expect("waiting");
		assert!(
			store
				.factor_ledger()
				.spend_step(secret, 100)
				.expect("records")
		);
	}

	remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");

	let ledger = store.factor_ledger();
	assert!(
		ledger.is_fresh(secrets[0].1, 100).expect("read"),
		"alice's step stayed"
	);
	assert!(
		!ledger.is_fresh(secrets[1].1, 100).expect("read"),
		"bob's step went"
	);
	assert!(store.pending_totp("alice").expect("read").is_none());
	assert!(store.pending_totp("bob").expect("read").is_some());
}

#[tokio::test]
async fn a_removal_that_stops_half_way_keeps_the_records_of_the_second_factor() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	let secret = "JBSWY3DPEHPK3PXP";
	add_account(&store, "bob", &format!("bob@{DOMAIN}"));
	store
		.set_totp("bob", Some(secret.to_string()))
		.expect("enrol");
	store
		.begin_totp("bob", secret, "marker".to_string(), None)
		.expect("waiting");
	assert!(
		store
			.factor_ledger()
			.spend_step(secret, 100)
			.expect("records")
	);
	// The suppression list is opened after the account is reserved.
	std::fs::write(dir.path().join("suppression"), b"not a directory").expect("block");

	let result = remove_account(&store, &spool, dir.path(), "bob", QueuePolicy::Drain, None).await;

	assert!(result.is_err(), "{result:?}");
	assert!(store.dynamic("bob").is_some(), "the account stays");
	assert!(
		!store.factor_ledger().is_fresh(secret, 100).expect("read"),
		"the step went"
	);
	assert!(store.pending_totp("bob").expect("read").is_some());
}

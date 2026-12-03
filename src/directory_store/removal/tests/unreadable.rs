//! A store the removal has to change at its end, and cannot read, stops it
//! before anything of the account is destroyed: the queue, the masked
//! addresses, the app passwords, the suppression list, the blobs and the
//! mailbox are all as they were. The account is not reserved either, so it
//! keeps obtaining tokens, and the removal runs again once the file is
//! repaired.

use super::base::{seed, store_and_spool};
use super::*;
use crate::directory_store::StoreError;

/// What the seeded account holds that the removal destroys.
#[derive(Debug, PartialEq, Eq)]
struct Held {
	queued: usize,
	masked: usize,
	app_passwords: usize,
	suppressed: usize,
	mailbox: bool,
	blob: bool,
}

fn blob(dir: &std::path::Path) -> std::path::PathBuf {
	dir.join("blobs/accounts/dora/ab/cd/blob")
}

fn held(dir: &std::path::Path, store: &AccountStore, spool: &crate::storage::FsSpool) -> Held {
	Held {
		queued: spool.list().expect("list").len(),
		masked: store.list_masked("dora").len(),
		app_passwords: crate::directory_store::AppPasswordStore::open(dir)
			.expect("app passwords")
			.for_account("dora")
			.len(),
		suppressed: crate::queue::SuppressionList::open(dir)
			.expect("suppression")
			.list_for("dora")
			.len(),
		mailbox: dir.join("accounts/dora/new/first.eml").exists(),
		blob: blob(dir).exists(),
	}
}

/// Seed the account and what the removal destroys, break the file `spoil`
/// breaks, and check that the removal fails with all of it in place.
async fn refused(spoil: impl FnOnce(&std::path::Path)) {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	std::fs::create_dir_all(blob(dir.path()).parent().expect("partition")).expect("mkdir");
	std::fs::write(blob(dir.path()), b"payload").expect("write blob");
	let before = held(dir.path(), &store, &spool);
	assert_eq!(
		before,
		Held {
			queued: 3,
			masked: 1,
			app_passwords: 1,
			suppressed: 1,
			mailbox: true,
			blob: true,
		},
		"the account is seeded with everything the removal destroys"
	);
	spoil(dir.path());

	// `Discard`: the queue is the first thing the removal would destroy.
	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"dora",
		QueuePolicy::Discard,
		None,
	)
	.await;

	assert!(matches!(result, Err(StoreError::Io(_))), "{result:?}");
	assert_eq!(held(dir.path(), &store, &spool), before, "nothing went");
	assert!(store.dynamic_account("dora").is_some(), "still there");
	let accounts = store.hold_accounts().expect("hold");
	assert!(
		!accounts.removal_pending("dora"),
		"the account was reserved"
	);
}

#[tokio::test]
async fn an_unreadable_refresh_store_stops_the_removal_before_it_destroys_anything() {
	refused(|dir| std::fs::write(dir.join("oauth_refresh.json"), b"{ not json").expect("write"))
		.await;
}

#[tokio::test]
async fn an_unreadable_identifier_file_stops_it_whether_or_not_the_store_is_there() {
	refused(|dir| {
		std::fs::write(dir.join("oauth_refresh_ids.json"), b"{ not json").expect("write")
	})
	.await;
	refused(|dir| {
		super::oauth::write_tokens(dir, &[("a", super::oauth::record("family", "dora"), None)]);
		std::fs::write(dir.join("oauth_refresh_ids.json"), b"{ not json").expect("write");
	})
	.await;
}

#[tokio::test]
async fn an_unreadable_evidence_policy_stops_it() {
	refused(|dir| {
		let root = crate::evidence::service::root_of(dir);
		std::fs::create_dir_all(&root).expect("mkdir");
		std::fs::write(root.join("policy.json"), b"{").expect("write");
	})
	.await;
}

#[tokio::test]
async fn an_unreadable_class_bindings_file_stops_it() {
	refused(|dir| std::fs::write(dir.join("class-bindings.json"), b"{").expect("write")).await;
}

#[tokio::test]
async fn once_the_file_is_repaired_the_removal_runs_again_and_finishes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let path = dir.path().join("oauth_refresh_ids.json");
	std::fs::write(&path, b"{ not json").expect("write");
	let first = remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None).await;
	assert!(first.is_err());

	std::fs::remove_file(&path).expect("repair");
	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("the removal runs with nothing to take over");
	assert!(store.dynamic_account("dora").is_none());
}

#[tokio::test]
async fn a_caller_refused_by_authorization_learns_nothing_of_an_unreadable_store() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let root = crate::evidence::service::root_of(dir.path());
	std::fs::create_dir_all(&root).expect("mkdir");
	std::fs::write(root.join("policy.json"), b"{").expect("write");
	let before = held(dir.path(), &store, &spool);

	let result = remove_account_if(
		&store,
		&spool,
		dir.path(),
		"dora",
		QueuePolicy::Discard,
		None,
		|_| false,
	)
	.await;

	let Err(StoreError::NotFound(name)) = &result else {
		panic!("the refusal is the authorization's, not the store's: {result:?}");
	};
	assert_eq!(name.as_str(), "dora");
	assert_eq!(held(dir.path(), &store, &spool), before, "nothing went");
	assert!(store.dynamic_account("dora").is_some(), "still there");
	let accounts = store.hold_accounts().expect("hold");
	assert!(
		!accounts.removal_pending("dora"),
		"the account was not reserved"
	);
}

//! Queue policy on removal, and names that never reach the filesystem.

use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::queue::SuppressionList;

use super::base::*;

#[tokio::test]
async fn discard_removes_only_the_accounts_queued_messages() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");

	let other_count_before = spool
		.list()
		.expect("list")
		.into_iter()
		.filter(|id| {
			spool
				.load(*id)
				.map(|e| e.envelope.reverse_path == "carol@elsewhere.example")
				.unwrap_or(false)
		})
		.count();
	assert_eq!(other_count_before, 1);

	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Discard,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(result.queued_messages_discarded, 2);
	assert_eq!(result.queued_messages_left, 0);

	let remaining = spool.list().expect("list");
	assert_eq!(
		remaining.len(),
		1,
		"only the other-account envelope survives"
	);
	for id in remaining {
		let entry = spool.load(id).expect("load");
		assert_eq!(entry.envelope.reverse_path, "carol@elsewhere.example");
	}
}

#[tokio::test]
async fn drain_leaves_the_queue_untouched() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");

	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(result.queued_messages_discarded, 0);
	assert_eq!(result.queued_messages_left, 2);

	let remaining = spool.list().expect("list");
	assert_eq!(remaining.len(), 3, "all three envelopes stay");
}

#[tokio::test]
async fn an_unknown_name_is_not_found_and_touches_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");

	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"ghost",
		QueuePolicy::Drain,
		None,
	)
	.await;
	assert!(matches!(
		result,
		Err(crate::directory_store::StoreError::NotFound(_))
	));

	// alice is still there; her satellites were not disturbed.
	assert_eq!(store.list_masked("alice").len(), 1);
	assert_eq!(
		crate::directory_store::AppPasswordStore::open(dir.path())
			.expect("app passwords")
			.for_account("alice")
			.len(),
		1
	);
	assert_eq!(
		SuppressionList::open(dir.path())
			.expect("suppression")
			.list_for("alice")
			.len(),
		1
	);
	assert_eq!(spool.list().expect("list").len(), 3);
}

/// A name with path separators or shell metacharacters must be
/// rejected by the validator before any directory is touched, even if
/// the directory is currently absent.
#[tokio::test]
async fn a_name_that_is_not_a_valid_account_name_never_reaches_the_filesystem() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());

	for bad in [
		"../escape",
		"../../etc",
		"name with space",
		"-leading-hyphen",
	] {
		let sentinel = dir.path().join("accounts").join(bad);
		let before = sentinel.exists();
		let result =
			remove_account(&store, &spool, dir.path(), bad, QueuePolicy::Drain, None).await;
		assert!(
			matches!(&result, Err(crate::directory_store::StoreError::Invalid(_))),
			"{bad} should be rejected as invalid"
		);
		let after = sentinel.exists();
		// The path does not exist before and must not exist after; the
		// name never reached the filesystem layer.
		assert_eq!(before, after, "name {bad} touched the filesystem");
	}
}

/// An entry that names the account's address as its sender is not the
/// account's unless the account submitted it: mail from that address that
/// another tenant forwarded is the other tenant's, and removing the account
/// with the queue discarded leaves it.
#[tokio::test]
async fn queue_tenant_owner_removal_discards_what_the_account_submitted_and_only_that() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");
	let forwarded = spool
		.store_owned(
			&crate::smtp::session::AcceptedMessage {
				reverse_path: "alice@example.org".to_string(),
				recipients: vec!["bob@elsewhere.example".to_string()],
				data: b"Subject: forwarded\r\n\r\nfrom alice, kept by another tenant\r\n".to_vec(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			Some("other.example"),
			&std::collections::BTreeMap::new(),
		)
		.expect("forwarded entry");
	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Discard,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(result.queued_messages_discarded, 2, "her own two");
	assert!(spool.load(forwarded).is_ok(), "the forwarded entry stays");
}

/// A held submission as undo send keeps it: `account` made it, and it waits
/// for the releaser.
fn hold(undo: &crate::storage::undo::UndoStore, account: &str) -> uuid::Uuid {
	let id = uuid::Uuid::now_v7();
	undo.hold(&crate::storage::undo::Held {
		id,
		account: account.to_string(),
		account_id: None,
		accepted_at: 0,
		release_at: u64::MAX / 2,
		message: crate::smtp::session::AcceptedMessage {
			reverse_path: format!("{account}@example.org"),
			recipients: vec!["bob@elsewhere.example".to_string()],
			data: b"Subject: held\r\n\r\nheld\r\n".to_vec(),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: true,
			no_dsn: Vec::new(),
		},
		submission: crate::smtp::sink::Submission::default(),
	})
	.expect("hold");
	id
}

/// The undo store under `dir`, as the removal opens it: the same directory
/// and the same (disabled) crypto the spool there carries.
fn undo_store(dir: &std::path::Path) -> crate::storage::undo::UndoStore {
	crate::storage::undo::UndoStore::open(dir, crate::storage::MessageCrypto::disabled())
		.expect("undo store")
}

#[tokio::test]
async fn discard_takes_back_what_the_account_held_and_only_that() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");
	add_account(&store, "carol", "carol@example.org");
	let undo = undo_store(dir.path());
	hold(&undo, "alice");
	let carols = hold(&undo, "carol");
	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Discard,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(
		result.queued_messages_discarded, 3,
		"two queued and one held"
	);
	assert_eq!(result.queued_messages_left, 0);
	let left: Vec<_> = undo.pending().expect("pending");
	assert_eq!(left.len(), 1, "another account's submission stays");
	assert_eq!(left[0].0.id, carols);
}

#[tokio::test]
async fn drain_leaves_what_the_account_held_and_counts_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");
	let undo = undo_store(dir.path());
	hold(&undo, "alice");
	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(result.queued_messages_discarded, 0);
	assert_eq!(result.queued_messages_left, 3, "two queued and one held");
	assert_eq!(undo.pending().expect("pending").len(), 1);
}

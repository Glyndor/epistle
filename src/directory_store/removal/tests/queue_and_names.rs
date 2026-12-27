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
pub(super) fn hold(undo: &crate::storage::undo::UndoStore, account: &str) -> uuid::Uuid {
	hold_as(undo, account, None)
}

/// [`hold`] for the account `account` as it was known by `account_id`.
fn hold_as(
	undo: &crate::storage::undo::UndoStore,
	account: &str,
	account_id: Option<crate::directory_store::AccountId>,
) -> uuid::Uuid {
	let id = uuid::Uuid::now_v7();
	undo.hold(&crate::storage::undo::Held {
		id,
		account: account.to_string(),
		account_id,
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
		served: Vec::new(),
		attempts: 0,
	})
	.expect("hold");
	id
}

/// The undo store under `dir`, as the removal opens it: the same directory
/// and the same (disabled) crypto the spool there carries.
pub(super) fn undo_store(dir: &std::path::Path) -> crate::storage::undo::UndoStore {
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
async fn discarding_the_held_submissions_of_alice_leaves_the_held_entry_of_bob() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "alice");
	add_account(&store, "bob", "bob@example.org");
	let undo = undo_store(dir.path());
	hold(&undo, "alice");
	let bobs = hold(&undo, "bob");
	remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Discard,
		None,
	)
	.await
	.expect("remove");
	let left: Vec<_> = undo.pending().expect("pending");
	assert_eq!(left.len(), 1, "bob's held submission stays");
	assert_eq!(left[0].0.id, bobs);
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

const REUSED: &str = "queue-id-alice";

/// An account called [`REUSED`], and what an earlier account of that name
/// left queued and held next to what the present one has: the spool entry and
/// the held submission of each. Returns the store, the spool, the undo store
/// and the ids of the earlier account's two.
fn two_generations(
	dir: &std::path::Path,
) -> (
	std::sync::Arc<crate::directory_store::AccountStore>,
	crate::storage::FsSpool,
	crate::storage::undo::UndoStore,
	(uuid::Uuid, uuid::Uuid),
) {
	let (store, spool) = store_and_spool(dir);
	add_account(&store, REUSED, "queue-id-alice@example.org");
	let present = store
		.account_id(REUSED)
		.expect("the account has an identifier");
	let earlier = crate::directory_store::AccountId::new();
	let address = "queue-id-alice@example.org";
	crate::log_id::set_for_tests(REUSED, earlier);
	enqueue(&spool, address, Some(REUSED), "earlier");
	crate::log_id::set_for_tests(REUSED, present);
	enqueue(&spool, address, Some(REUSED), "present");
	let undo = undo_store(dir);
	let held = hold_as(&undo, REUSED, Some(earlier));
	hold_as(&undo, REUSED, Some(present));
	let queued = spool
		.list()
		.expect("list")
		.into_iter()
		.find(|id| spool.load(*id).expect("load").envelope.account_id == Some(earlier))
		.expect("the earlier account's entry");
	(store, spool, undo, (queued, held))
}

#[tokio::test]
async fn discard_leaves_the_queue_an_earlier_account_of_the_name_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool, undo, (queued, held)) = two_generations(dir.path());
	let result = remove_account(
		&store,
		&spool,
		dir.path(),
		REUSED,
		QueuePolicy::Discard,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(
		result.queued_messages_discarded, 2,
		"the present account's entry and held submission"
	);
	assert_eq!(result.queued_messages_left, 0);
	assert_eq!(spool.list().expect("list"), vec![queued]);
	let left = undo.pending().expect("pending");
	assert_eq!(left.len(), 1);
	assert_eq!(left[0].0.id, held);
}

#[tokio::test]
async fn drain_does_not_count_what_an_earlier_account_of_the_name_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool, _, _) = two_generations(dir.path());
	let result = remove_account(&store, &spool, dir.path(), REUSED, QueuePolicy::Drain, None)
		.await
		.expect("remove");
	assert_eq!(result.queued_messages_discarded, 0);
	assert_eq!(
		result.queued_messages_left, 2,
		"the present account's entry and held submission"
	);
	assert_eq!(spool.list().expect("list").len(), 2, "both entries stay");
}

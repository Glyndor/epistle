//! The sibling locks of the uploads, as the sweep and the intent see them: a
//! sweep unlinks only the locks nobody holds, and a write whose lock stays
//! held past the bound records no intent and does not start.

use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;

use uuid::Uuid;

use super::super::{Charge, LOCK, apply, begin, known_bytes, read, uploads};
use crate::api::jmap::blob_path;
use crate::storage::lock::FileLock;
use crate::storage::{BlobAccount, create_private_dir};

/// Hold the upload lock at `path` in another thread until the sender is used
/// or dropped.
fn hold(path: PathBuf) -> (Sender<()>, JoinHandle<()>) {
	let (held_tx, held_rx) = channel();
	let (release_tx, release_rx) = channel::<()>();
	let holder = std::thread::spawn(move || {
		let _lock = FileLock::acquire(&path).expect("hold the upload lock");
		held_tx.send(()).expect("signal");
		let _ = release_rx.recv();
	});
	held_rx.recv().expect("the lock is held");
	(release_tx, holder)
}

fn alice() -> BlobAccount {
	BlobAccount::new("alice").expect("alice")
}

#[test]
fn a_sweep_unlinks_only_the_upload_locks_nobody_holds() {
	let dir = tempfile::tempdir().expect("tempdir");
	let held_id = Uuid::now_v7();
	let free_id = Uuid::now_v7();
	std::fs::write(uploads::path(dir.path(), free_id), b"").expect("the free lock");
	let (release, holder) = hold(uploads::path(dir.path(), held_id));

	uploads::sweep(dir.path());

	assert!(
		uploads::path(dir.path(), held_id).exists(),
		"the held lock stays"
	);
	assert!(
		!uploads::path(dir.path(), free_id).exists(),
		"the free lock is unlinked"
	);
	release.send(()).expect("release");
	holder.join().expect("holder");
}

/// A write whose upload lock stays held past the bound is refused before its
/// intent is recorded, so the blob is not counted and the write does not start.
#[test]
fn an_upload_whose_lock_stays_held_records_no_intent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	let account_dir = blob_path::account_dir(dir.path(), &alice()).expect("account dir");
	let root = blob_path::private_root(dir.path()).expect("private root");
	create_private_dir(&root, &account_dir).expect("account dir");
	let id = Uuid::now_v7();
	let (release, holder) = hold(uploads::path(&account_dir, id));

	let intended = rt.block_on(Charge::new(dir.path(), &alice(), id, 30, true).intend());

	assert!(
		intended.is_err(),
		"a write whose lock stays held is refused"
	);
	let recorded =
		read(dir.path(), &alice()).is_some_and(|ledger| ledger.intents.contains_key(&id));
	assert!(!recorded, "no intent is recorded for the blob");
	release.send(()).expect("release");
	holder.join().expect("holder");
}

/// The listing that follows a write sets the ledger from an empty store.
fn list_nothing(dir: &std::path::Path) {
	let listing = begin(dir, &alice()).expect("begin");
	apply(dir, &alice(), &listing, &[]).expect("apply");
}

/// An account partition to upload into, under `dir`.
fn partition(dir: &std::path::Path) -> PathBuf {
	let account_dir = blob_path::account_dir(dir, &alice()).expect("account dir");
	let root = blob_path::private_root(dir).expect("private root");
	create_private_dir(&root, &account_dir).expect("account dir");
	account_dir
}

fn current_thread() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime")
}

/// A write that stored nothing and whose intent could not be taken back: the
/// next listing does not count it.
#[test]
fn an_intent_that_could_not_be_discarded_is_dropped_by_the_next_listing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = current_thread();
	let account_dir = partition(dir.path());
	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 30, true).intend())
		.expect("intend");
	let (release, holder) = hold(account_dir.join(LOCK));

	let discarded = rt.block_on(charge.discard());

	release.send(()).expect("release");
	holder.join().expect("holder");
	assert!(discarded.is_err(), "the ledger lock was held");
	list_nothing(dir.path());
	assert_eq!(known_bytes(dir.path(), &alice()), 0);
	assert!(!uploads::path(&account_dir, id).exists());
}

/// A client that leaves after the intent: the next listing counts no bytes and
/// removes the lock file.
#[test]
fn an_intent_nobody_finishes_is_dropped_by_the_next_listing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = current_thread();
	let account_dir = partition(dir.path());
	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 30, true).intend())
		.expect("intend");

	drop(charge);

	list_nothing(dir.path());
	assert_eq!(known_bytes(dir.path(), &alice()), 0);
	assert!(!uploads::path(&account_dir, id).exists());
}

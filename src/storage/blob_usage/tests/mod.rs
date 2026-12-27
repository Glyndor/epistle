use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use uuid::Uuid;

use super::refresh::{has_turn, listed_within};
use super::{
	Charge, LEDGER_LOCK_WAIT, LOCK, accounts_with_ledger, apply, begin, is_listed, known_bytes,
	record,
};
use crate::api::jmap::blob_path;
use crate::storage::lock::FileLock;
use crate::storage::{BlobAccount, BlobBackend, BlobError, RemoteBlob};

type Wait<'a, T> = Pin<Box<dyn Future<Output = Result<T, BlobError>> + Send + 'a>>;

/// A store that holds nothing and counts the listings asked of it.
#[derive(Default)]
struct Listings(AtomicUsize);

impl BlobBackend for Listings {
	fn get(&self, _: &BlobAccount, _: Uuid, _: &str) -> Wait<'_, Option<Vec<u8>>> {
		Box::pin(async { Ok(None) })
	}

	fn put(&self, _: &BlobAccount, _: Uuid, _: &str, _: &[u8]) -> Wait<'_, ()> {
		Box::pin(async { Ok(()) })
	}

	fn delete(&self, _: &BlobAccount, _: Uuid, _: &str) -> Wait<'_, ()> {
		Box::pin(async { Ok(()) })
	}

	fn list(&self) -> Wait<'_, Vec<Uuid>> {
		Box::pin(async { Ok(Vec::new()) })
	}

	fn keeps_remotely(&self) -> bool {
		true
	}

	fn account_blobs(&self, _: &BlobAccount) -> Wait<'_, Vec<RemoteBlob>> {
		self.0.fetch_add(1, Ordering::SeqCst);
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// Hold the ledger lock of alice in another thread until the returned sender
/// is used or dropped.
fn hold_ledger_lock(
	dir: &std::path::Path,
) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
	let path = blob_path::account_dir(dir, &alice())
		.expect("account dir")
		.join(LOCK);
	let (held_tx, held_rx) = std::sync::mpsc::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
	let holder = std::thread::spawn(move || {
		let _lock = FileLock::acquire(&path).expect("hold the ledger lock");
		held_tx.send(()).expect("signal");
		let _ = release_rx.recv();
	});
	held_rx.recv().expect("the lock is held");
	(release_tx, holder)
}

fn runtime(workers: usize) -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_multi_thread()
		.worker_threads(workers)
		.enable_all()
		.build()
		.expect("runtime")
}

fn alice() -> BlobAccount {
	BlobAccount::new("alice").expect("alice")
}

fn blob(bytes: u64) -> RemoteBlob {
	RemoteBlob {
		id: Uuid::now_v7(),
		bytes,
		modified: None,
	}
}

#[test]
fn a_blob_added_while_a_listing_runs_stays_counted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let listing = begin(dir.path(), &alice()).expect("begin");
	record(dir.path(), &alice(), Uuid::now_v7(), 50).expect("record");

	apply(dir.path(), &alice(), &listing, &[blob(7)]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 57);
	assert!(is_listed(dir.path(), &alice()));
}

#[test]
fn an_older_listing_does_not_replace_a_newer_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let older = begin(dir.path(), &alice()).expect("begin");
	let newer = begin(dir.path(), &alice()).expect("begin");

	apply(dir.path(), &alice(), &newer, &[blob(9)]).expect("apply");
	apply(dir.path(), &alice(), &older, &[]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 9);
}

#[test]
fn a_charge_is_added_when_dropped_and_not_when_discarded() {
	let dir = tempfile::tempdir().expect("tempdir");

	Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, true).discard();
	assert_eq!(known_bytes(dir.path(), &alice()), 0);

	drop(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, true));
	assert_eq!(known_bytes(dir.path(), &alice()), 30);
	assert!(
		!is_listed(dir.path(), &alice()),
		"an addition is no listing"
	);
}

/// A listing that already shows a blob whose write has not ended does not
/// count it on top of the charge.
#[test]
fn a_blob_listed_before_its_write_ends_is_counted_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let written = blob(30);
	let charge = Charge::new(dir.path(), &alice(), written.id, 30, true);
	let listing = begin(dir.path(), &alice()).expect("begin");
	apply(dir.path(), &alice(), &listing, &[written, blob(7)]).expect("apply");

	drop(charge);

	assert_eq!(known_bytes(dir.path(), &alice()), 37);
}

#[test]
fn a_charge_without_a_limit_adds_only_to_a_ledger_that_exists() {
	let dir = tempfile::tempdir().expect("tempdir");

	drop(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, false));
	assert!(accounts_with_ledger(dir.path()).is_empty());

	record(dir.path(), &alice(), Uuid::now_v7(), 5).expect("record");
	drop(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, false));
	assert_eq!(known_bytes(dir.path(), &alice()), 35);
}

#[test]
fn a_ledger_change_gives_up_when_the_lock_stays_busy() {
	let dir = tempfile::tempdir().expect("tempdir");
	record(dir.path(), &alice(), Uuid::now_v7(), 1).expect("record");
	let (release, holder) = hold_ledger_lock(dir.path());

	let started = std::time::Instant::now();
	let error = record(dir.path(), &alice(), Uuid::now_v7(), 1).expect_err("the lock is busy");

	assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
	assert!(started.elapsed() >= LEDGER_LOCK_WAIT);
	let _ = release.send(());
	holder.join().expect("holder");
}

/// A listing that waits for the ledger lock hands its worker over, so that the
/// other task of the runtime runs while the lock is held.
#[test]
fn a_listing_waiting_for_the_ledger_lock_leaves_the_runtime_free() {
	let dir = tempfile::tempdir().expect("tempdir");
	record(dir.path(), &alice(), Uuid::now_v7(), 1).expect("record");
	let (release, holder) = hold_ledger_lock(dir.path());
	let data_dir = dir.path().to_path_buf();
	let backend: Arc<dyn BlobBackend> = Arc::new(Listings::default());

	let (other, listing) = runtime(1).block_on(async move {
		let listing = tokio::spawn(async move {
			listed_within(backend, &data_dir, alice(), Duration::from_secs(60)).await
		});
		let other = tokio::time::timeout(Duration::from_secs(5), tokio::spawn(async { 7 })).await;
		let _ = release.send(());
		(other, listing.await)
	});
	holder.join().expect("holder");

	assert!(matches!(other, Ok(Ok(7))), "the other task ran: {other:?}");
	assert!(listing.expect("listing"));
}

/// A listing that gave up on a busy lock does not hold the next caller back
/// for the back-off: the next caller starts a listing at once.
#[test]
fn a_busy_ledger_does_not_arm_the_back_off() {
	let dir = tempfile::tempdir().expect("tempdir");
	record(dir.path(), &alice(), Uuid::now_v7(), 1).expect("record");
	let (release, holder) = hold_ledger_lock(dir.path());
	let data_dir = dir.path().to_path_buf();
	let listings = Arc::new(Listings::default());
	let backend: Arc<dyn BlobBackend> = listings.clone();

	let second = runtime(2).block_on(async move {
		// The first listing waits for the busy lock and gives up at its deadline;
		// this call waits for it to end, since it holds the turn of the account.
		let _ = listed_within(
			Arc::clone(&backend),
			&data_dir,
			alice(),
			Duration::from_millis(50),
		)
		.await;
		let _ = listed_within(
			Arc::clone(&backend),
			&data_dir,
			alice(),
			Duration::from_secs(60),
		)
		.await;
		let _ = release.send(());
		listed_within(backend, &data_dir, alice(), Duration::from_secs(60)).await
	});
	holder.join().expect("holder");

	assert!(second, "the next caller listed the account");
	assert_eq!(listings.0.load(Ordering::SeqCst), 1);
}

#[test]
fn a_listed_account_leaves_the_turn_map() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().to_path_buf();
	let backend: Arc<dyn BlobBackend> = Arc::new(Listings::default());

	let listed = runtime(2).block_on(async move {
		listed_within(backend, &data_dir, alice(), Duration::from_secs(5)).await
	});

	assert!(listed);
	assert!(!has_turn(dir.path(), &alice()));
}

/// A blob added while a listing runs, which the listing then shows, is counted
/// once: the listing's figure replaces the addition.
#[test]
fn a_blob_added_during_a_listing_and_then_shown_by_it_is_counted_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let listing = begin(dir.path(), &alice()).expect("begin");
	let id = Uuid::now_v7();
	record(dir.path(), &alice(), id, 50).expect("record");

	let shown = RemoteBlob {
		id,
		bytes: 50,
		modified: None,
	};
	apply(dir.path(), &alice(), &listing, &[shown]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 50);
}

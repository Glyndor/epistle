mod upload_locks;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::refresh::{has_turn, listed_within};
use super::{
	Charge, LEDGER_LOCK_WAIT, LOCK, accounts_with_ledger, apply, begin, is_listed, known_bytes,
	read, record,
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
fn a_charge_is_counted_when_settled_and_not_when_discarded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);

	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, true).intend())
		.expect("intend");
	assert_eq!(known_bytes(dir.path(), &alice()), 30);
	rt.block_on(charge.discard()).expect("discard");
	assert_eq!(known_bytes(dir.path(), &alice()), 0);

	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, true).intend())
		.expect("intend");
	rt.block_on(charge.settle()).expect("settle");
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
	let rt = runtime(1);
	let written = blob(30);
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), written.id, 30, true).intend())
		.expect("intend");
	let listing = begin(dir.path(), &alice()).expect("begin");
	apply(dir.path(), &alice(), &listing, &[written, blob(7)]).expect("apply");

	rt.block_on(charge.settle()).expect("settle");

	assert_eq!(known_bytes(dir.path(), &alice()), 37);
}

#[test]
fn a_charge_without_a_limit_adds_only_to_a_ledger_that_exists() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);

	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, false).intend())
		.expect("intend");
	rt.block_on(charge.settle()).expect("settle");
	assert!(accounts_with_ledger(dir.path()).is_empty());

	record(dir.path(), &alice(), Uuid::now_v7(), 5).expect("record");
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), Uuid::now_v7(), 30, false).intend())
		.expect("intend");
	rt.block_on(charge.settle()).expect("settle");
	assert_eq!(known_bytes(dir.path(), &alice()), 35);
}

/// A listing shows a settled charge with fewer bytes than it was charged with:
/// the charge stands, and the blob is counted once.
#[test]
fn a_blob_listed_with_fewer_bytes_than_its_charge_keeps_the_charge_and_is_counted_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);
	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 50, true).intend())
		.expect("intend");
	let listing = begin(dir.path(), &alice()).expect("begin");
	rt.block_on(charge.settle()).expect("settle");

	let shown = RemoteBlob {
		id,
		bytes: 7,
		modified: None,
	};
	apply(dir.path(), &alice(), &listing, &[shown]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 50);
	assert_eq!(read(dir.path(), &alice()).expect("ledger").blobs, 1);
}

/// Two listings that overlap, both begun before a charge is settled, do not
/// reduce the charge when they are applied.
#[test]
fn two_overlapping_listings_do_not_reduce_a_settled_charge() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);
	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 50, true).intend())
		.expect("intend");
	let first = begin(dir.path(), &alice()).expect("begin");
	let second = begin(dir.path(), &alice()).expect("begin");
	rt.block_on(charge.settle()).expect("settle");

	let shown = RemoteBlob {
		id,
		bytes: 7,
		modified: None,
	};
	apply(dir.path(), &alice(), &first, &[shown]).expect("apply");
	apply(dir.path(), &alice(), &second, &[]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 50);
}

/// A settlement that cannot be recorded leaves the charge counted, and the next
/// listing that shows the blob settles it at the charged size.
#[test]
fn a_failed_settlement_keeps_the_charge_counted_until_a_listing_settles_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);
	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 50, true).intend())
		.expect("intend");
	let (release, holder) = hold_ledger_lock(dir.path());

	let settled = rt.block_on(charge.settle());
	assert!(settled.is_err(), "the busy lock fails the settlement");
	assert_eq!(known_bytes(dir.path(), &alice()), 50);

	let _ = release.send(());
	holder.join().expect("holder");
	let listing = begin(dir.path(), &alice()).expect("begin");
	let shown = RemoteBlob {
		id,
		bytes: 50,
		modified: None,
	};
	apply(dir.path(), &alice(), &listing, &[shown]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 50);
	assert_eq!(read(dir.path(), &alice()).expect("ledger").blobs, 1);
}

/// A process that ends between the write and the settlement leaves the intent
/// in the ledger; the next start's listing counts the blob once.
#[test]
fn a_blob_written_before_the_process_ended_is_counted_once_at_the_next_start() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);
	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 50, true).intend())
		.expect("intend");
	// The write ends and the process stops before the settlement: only the
	// drop of the charge is left, as the end of the process would leave it.
	drop(charge);

	let listing = begin(dir.path(), &alice()).expect("begin");
	let shown = RemoteBlob {
		id,
		bytes: 50,
		modified: None,
	};
	apply(dir.path(), &alice(), &listing, &[shown]).expect("apply");

	assert_eq!(known_bytes(dir.path(), &alice()), 50);
	assert_eq!(read(dir.path(), &alice()).expect("ledger").blobs, 1);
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
		let _ = listed_within(Arc::clone(&backend), &data_dir, alice(), LEDGER_LOCK_WAIT).await;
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

const ROLE: &str = "EPISTLE_BLOB_USAGE_ROLE";
const DIR: &str = "EPISTLE_BLOB_USAGE_DIR";
const ID: &str = "EPISTLE_BLOB_USAGE_ID";
const INTENDED: &str = "intended";
const SETTLE: &str = "settle";

/// The data directory and blob of a writing child process, when this process
/// was started as the child of the test named `role`.
fn writer_role(role: &str) -> Option<(PathBuf, Uuid)> {
	if std::env::var(ROLE).ok()? != role {
		return None;
	}
	let dir = PathBuf::from(std::env::var_os(DIR)?);
	let id = Uuid::parse_str(&std::env::var(ID).ok()?).ok()?;
	Some((dir, id))
}

/// The writing side of a blob, in another process: record the intent, mark
/// it, wait until the parent has looked at the ledger, then settle the write.
fn act_as_writer(dir: &Path, id: Uuid) {
	let rt = runtime(1);
	let charge = rt
		.block_on(Charge::new(dir, &alice(), id, 50, true).intend())
		.expect("intend");
	std::fs::write(dir.join(INTENDED), b"").expect("marker");
	wait_for(&dir.join(SETTLE));
	rt.block_on(charge.settle()).expect("settle");
}

/// Start the writing side in another process and wait until its intent is
/// recorded.
fn start_writer(role: &str, dir: &Path, id: Uuid) -> Child {
	let child = Command::new(std::env::current_exe().expect("test binary"))
		.args(["--exact", &format!("storage::blob_usage::tests::{role}")])
		.env(ROLE, role)
		.env(DIR, dir)
		.env(ID, id.to_string())
		.stdout(Stdio::null())
		.stderr(Stdio::null())
		.spawn()
		.expect("spawn the writer");
	wait_for(&dir.join(INTENDED));
	child
}

/// Let the writing side settle its write and check that it succeeded.
fn finish_writer(dir: &Path, mut child: Child) {
	std::fs::write(dir.join(SETTLE), b"").expect("marker");
	assert!(
		child.wait().expect("writer exit").success(),
		"the writer failed"
	);
}

fn wait_for(path: &Path) {
	let start = Instant::now();
	while !path.exists() {
		assert!(
			start.elapsed() < Duration::from_secs(30),
			"timed out waiting for {}",
			path.display()
		);
		std::thread::sleep(Duration::from_millis(10));
	}
}

/// The listing of this process sees only part of a blob that another process
/// is writing; the blob stays counted at its charged size, once.
#[test]
fn a_partial_listing_of_another_processes_write_is_counted_once() {
	const NAME: &str = "a_partial_listing_of_another_processes_write_is_counted_once";
	if let Some((dir, id)) = writer_role(NAME) {
		act_as_writer(&dir, id);
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let writer = start_writer(NAME, dir.path(), id);

	let listing = begin(dir.path(), &alice()).expect("begin");
	let partial = RemoteBlob {
		id,
		bytes: 20,
		modified: None,
	};
	apply(dir.path(), &alice(), &listing, &[partial]).expect("apply");
	assert_eq!(known_bytes(dir.path(), &alice()), 50);

	finish_writer(dir.path(), writer);
	assert_eq!(known_bytes(dir.path(), &alice()), 50);
	assert_eq!(read(dir.path(), &alice()).expect("ledger").blobs, 1);
}

/// A listing that does not show the blob of another process's write, which is
/// still being written, keeps the intent of that write.
#[test]
fn a_listing_without_the_payload_keeps_the_intent_of_another_processes_write() {
	const NAME: &str = "a_listing_without_the_payload_keeps_the_intent_of_another_processes_write";
	if let Some((dir, id)) = writer_role(NAME) {
		act_as_writer(&dir, id);
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let writer = start_writer(NAME, dir.path(), id);

	let listing = begin(dir.path(), &alice()).expect("begin");
	apply(dir.path(), &alice(), &listing, &[]).expect("apply");
	assert_eq!(known_bytes(dir.path(), &alice()), 50);

	finish_writer(dir.path(), writer);
	assert_eq!(known_bytes(dir.path(), &alice()), 50);
	assert_eq!(read(dir.path(), &alice()).expect("ledger").blobs, 1);
}

#[test]
fn a_settled_or_discarded_upload_leaves_no_lock_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);
	let account_dir = blob_path::account_dir(dir.path(), &alice()).expect("account dir");

	let settled = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), settled, 30, true).intend())
		.expect("intend");
	assert!(super::uploads::path(&account_dir, settled).exists());
	rt.block_on(charge.settle()).expect("settle");
	assert!(!super::uploads::path(&account_dir, settled).exists());

	let discarded = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), discarded, 30, true).intend())
		.expect("intend");
	rt.block_on(charge.discard()).expect("discard");
	assert!(!super::uploads::path(&account_dir, discarded).exists());
}

#[test]
fn a_lock_a_crash_left_is_unlinked_by_the_next_listing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let rt = runtime(1);
	let account_dir = blob_path::account_dir(dir.path(), &alice()).expect("account dir");

	let id = Uuid::now_v7();
	let charge = rt
		.block_on(Charge::new(dir.path(), &alice(), id, 30, true).intend())
		.expect("intend");
	drop(charge);
	assert!(super::uploads::path(&account_dir, id).exists());

	begin(dir.path(), &alice()).expect("listing");
	assert!(!super::uploads::path(&account_dir, id).exists());
}

/// The ledger records an identifier and 1000 bytes; the account is asked
/// without one (the log map is empty). Its own bytes are still counted.
#[test]
fn a_ledger_with_an_identifier_is_counted_for_the_same_name_without_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = crate::directory_store::AccountId::new();
	let with_id = BlobAccount::new_with_id("alice", Some(id)).expect("alice");
	record(dir.path(), &with_id, Uuid::now_v7(), 1000).expect("record");

	assert_eq!(known_bytes(dir.path(), &alice()), 1000);
}

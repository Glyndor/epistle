use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::config::Config;
use crate::updates::state;
use crate::updates::task::{once, spawn, until};

fn config(dir: &Path, updates: &str) -> Config {
	let text = format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['example.org']\n{updates}",
		dir.canonicalize().expect("dir")
	);
	Config::parse_text(&text, Path::new("mail.toml")).expect("config")
}

#[tokio::test]
async fn a_server_with_the_check_off_starts_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(spawn(&config(dir.path(), "[updates]\ncheck = false\n")).is_none());
	let mut held = config(dir.path(), "");
	held.hold_outbound = true;
	assert!(spawn(&held).is_none(), "`epistle local` stays offline");
	let on = spawn(&config(dir.path(), "")).expect("on by default");
	on.abort();
}

#[tokio::test]
async fn the_server_asks_once_a_day() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let server = Server::start(signer.publish(&sample(10, &[("9.0.0", 5, false)])));
	let source = Source::local(&server.url, signer.key());
	once(dir.path(), &source, 100_000).await;
	once(dir.path(), &source, 100_000 + 3_600).await;
	assert_eq!(server.requests().len(), 2, "one index and one signature");
	once(dir.path(), &source, 100_000 + 86_400).await;
	assert_eq!(server.requests().len(), 4);
}

/// With no network the turn ends, and only the failure is kept: a refused
/// connection, and an address that accepts and never answers, as a network
/// with no way out does, which ends at the deadline of the request.
#[tokio::test]
async fn without_a_network_the_turn_ends_and_records_only_the_failure() {
	let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
	let refused = closed.local_addr().expect("address");
	drop(closed);
	let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
	let mute = silent.local_addr().expect("address");
	for address in [refused, mute] {
		let dir = tempfile::tempdir().expect("tempdir");
		let source = Source::local(
			&format!("http://{address}/releases.json"),
			Signer::new().key(),
		);
		let turn = once(dir.path(), &source, 100_000);
		tokio::time::timeout(std::time::Duration::from_secs(40), turn)
			.await
			.expect("the request has a deadline");
		let found = state::load(dir.path()).expect("load");
		assert_eq!(found.failing_since, Some(100_000), "{address}");
		assert_eq!(found.checked_at, None, "{address}");
		assert!(found.index.is_none(), "{address}");
	}
}

#[test]
fn the_next_turn_is_the_next_time_the_day_reaches_the_minute() {
	assert_eq!(until(1, 0), 60);
	assert_eq!(until(1, 60), 86_400);
	assert_eq!(until(1, 61), 86_399);
}

/// A state lock another holder keeps past the wait is busy, and the file is
/// not written. The next turn, with the lock free, writes it.
#[test]
fn a_held_state_lock_is_busy_and_the_next_turn_writes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let holder =
		crate::storage::lock::FileLock::acquire(&dir.path().join(".updates.lock")).expect("holder");
	let wait = std::time::Duration::from_millis(50);
	let error = state::update_within(dir.path(), wait, |state| state.checked_at = Some(1))
		.expect_err("busy");
	assert!(crate::storage::lock::is_busy(&error));
	assert!(!dir.path().join("updates.json").exists());
	drop(holder);
	state::update_within(dir.path(), wait, |state| state.checked_at = Some(1)).expect("next turn");
	assert_eq!(state::load(dir.path()).expect("load").checked_at, Some(1));
}

/// A state write waits for the lock on a thread that is not the runtime
/// worker, so the other tasks of the worker keep running meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_state_write_waiting_for_its_lock_does_not_stall_the_runtime() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(".updates.lock");
	let (held, acquired) = std::sync::mpsc::channel();
	let holder = std::thread::spawn(move || {
		let lock = crate::storage::lock::FileLock::acquire(&path).expect("holder");
		held.send(()).expect("signal");
		std::thread::sleep(std::time::Duration::from_millis(500));
		drop(lock);
	});
	acquired.recv().expect("acquired");
	let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
	let counter = ticks.clone();
	let ticker = tokio::spawn(async move {
		let mut every = tokio::time::interval(std::time::Duration::from_millis(10));
		loop {
			every.tick().await;
			counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		}
	});
	let before = ticks.load(std::sync::atomic::Ordering::SeqCst);
	state::update(dir.path(), |state| state.checked_at = Some(1)).expect("written");
	let during = ticks.load(std::sync::atomic::Ordering::SeqCst) - before;
	ticker.abort();
	holder.join().expect("holder");
	assert!(during >= 5, "the worker ticked only {during} times");
	assert_eq!(state::load(dir.path()).expect("load").checked_at, Some(1));
}

/// A state read runs on a thread that is not the runtime worker. The read is
/// made from a spawned task: the body of the test is not on a worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_state_read_does_not_stall_the_runtime() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("updates.json"), b"{}").expect("state");
	let path = dir.path().to_path_buf();
	tokio::spawn(async move {
		crate::util::fs_walk::rooted::hook::set(|| {
			assert!(
				crate::util::blocking::runtime_goes_on(),
				"state loading blocked the runtime worker"
			);
		});
		state::load(&path).expect("loaded");
	})
	.await
	.expect("read");
}

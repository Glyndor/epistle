//! The salt shown for a login nobody holds comes from the key of the data
//! directory, so it is the same after a restart and differs between servers.

use std::sync::{Arc, Barrier};
use std::time::Duration;

use crate::smtp::scram::decoy::{LOCK_FILE, open, salt_under};
use crate::storage::lock::FileLock;

#[test]
fn a_restart_reads_the_same_key_and_shows_the_same_salt() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = open(dir.path()).expect("first start");
	let second = open(dir.path()).expect("second start");
	assert_eq!(
		salt_under(&first, "nobody@example.org"),
		salt_under(&second, "nobody@example.org"),
		"the salt of a login nobody holds is the same after a restart"
	);
}

#[test]
fn another_data_directory_shows_other_salts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let other = tempfile::tempdir().expect("tempdir");
	let here = open(dir.path()).expect("key");
	let there = open(other.path()).expect("key");
	assert_ne!(
		salt_under(&here, "nobody"),
		salt_under(&there, "nobody"),
		"two servers do not show the same decoy salts"
	);
}

#[test]
fn the_salt_ignores_the_case_of_the_login_and_has_the_length_of_a_real_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = open(dir.path()).expect("key");
	let salt = salt_under(&key, "Nobody");
	assert_eq!(salt, salt_under(&key, "nobody"));
	assert_eq!(salt.len(), 16);
}

#[test]
fn opening_the_key_waits_while_another_start_holds_the_key_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let held = FileLock::acquire(&dir.path().join(LOCK_FILE)).expect("the lock");
	let path = dir.path().to_path_buf();
	let (sent, opened) = std::sync::mpsc::channel();
	let opener = std::thread::spawn(move || {
		let _ = sent.send(open(&path).is_ok());
	});
	assert!(
		opened.recv_timeout(Duration::from_millis(300)).is_err(),
		"the start waits for the lock the other start holds before it creates or reads the key"
	);
	drop(held);
	assert!(
		opened
			.recv_timeout(Duration::from_secs(10))
			.expect("the start finishes once the lock is free"),
		"the start opens the key"
	);
	opener.join().expect("opener thread");
}

#[test]
fn concurrent_first_starts_keep_the_key_that_is_on_disk() {
	let dir = tempfile::tempdir().expect("tempdir");
	let start = Arc::new(Barrier::new(8));
	let openers: Vec<_> = (0..8)
		.map(|_| {
			let (path, start) = (dir.path().to_path_buf(), Arc::clone(&start));
			std::thread::spawn(move || {
				start.wait();
				salt_under(&open(&path).expect("first start"), "nobody")
			})
		})
		.collect();
	let salts: Vec<Vec<u8>> = openers
		.into_iter()
		.map(|opener| opener.join().expect("opener thread"))
		.collect();
	let on_disk = salt_under(&open(dir.path()).expect("later start"), "nobody");
	assert!(
		salts.iter().all(|salt| *salt == on_disk),
		"every start shows the key that is on disk"
	);
}

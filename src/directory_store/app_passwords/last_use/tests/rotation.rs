//! A rotation is the same credential with a new secret.

use super::*;
use crate::storage::lock::FileLock;

/// A store holding alice's credential, used once at `at`.
fn used(at: u64) -> (tempfile::TempDir, AppPasswordStore) {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", app()).expect("add");
	let seen = record("phone", Some(1_000), at, Protocol::Imaps, None);
	write(dir.path(), seen).expect("write");
	(dir, store)
}

fn rotated(store: &mut AppPasswordStore) -> AppPassword {
	store
		.rotate("alice", "phone", "$argon2id$rotated".to_string())
		.expect("rotate");
	store.for_account("alice")[0].clone()
}

fn last_use(dir: &Path, app: &AppPassword) -> Option<u64> {
	let uses = Uses::load(dir).expect("load");
	uses.of("alice", app).map(|used| used.at)
}

#[test]
fn a_rotation_keeps_the_last_use() {
	let (dir, mut store) = used(10_000);
	let next = rotated(&mut store);
	assert_ne!(next.current_number(), app().current_number());
	assert_eq!(last_use(dir.path(), &next), Some(10_000));
	let records = Uses::load(dir.path()).expect("load").records;
	assert_eq!(records.len(), 1);
	assert_eq!(records[0].number, Some(next.current_number()));
}

#[test]
fn an_old_credential_rotated_after_a_recent_use_is_not_unused() {
	let now = 1_000 + 2 * UNUSED_AFTER_SECS;
	let (dir, mut store) = used(now - 60);
	let next = rotated(&mut store);
	let uses = Uses::load(dir.path()).expect("load");
	assert!(!uses.unused("alice", &next, now));
}

#[test]
fn a_rotation_while_the_history_is_locked_is_carried_at_the_next_start() {
	let (dir, mut store) = used(10_000);
	let held = FileLock::acquire(&lock_path(&dir.path().join(FILE))).expect("lock");
	let next = rotated(&mut store);
	drop(held);
	// Not moved yet, and already read as the credential's own.
	assert_eq!(last_use(dir.path(), &next), Some(10_000));
	UseRecorder::new(dir.path());
	let records = Uses::load(dir.path()).expect("load").records;
	assert_eq!(records.len(), 1);
	assert_eq!(records[0].number, Some(next.current_number()));
}

#[test]
fn a_use_of_the_old_secret_written_after_the_rotation_is_dropped() {
	let (dir, mut store) = used(10_000);
	let queued = record("phone", Some(1_000), 20_000, Protocol::Pop3s, None);
	let next = rotated(&mut store);
	write(dir.path(), queued).expect("write");
	assert_eq!(last_use(dir.path(), &next), Some(10_000));
}

#[test]
fn a_new_credential_after_a_rotated_one_shows_no_use() {
	let (dir, mut store) = used(10_000);
	rotated(&mut store);
	store.remove("alice", "phone").expect("remove");
	let next = AppPassword {
		hash: "$argon2id$another".to_string(),
		..app()
	};
	store.add("alice", next.clone()).expect("add");
	assert_eq!(last_use(dir.path(), &next), None);
}

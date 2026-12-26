//! The waits for the two locks: who waits how long, that a runtime worker is
//! handed over meanwhile, and that the notes of copies survive a stop.

use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::imap::mailbox::{Arrival, Filing};
use crate::imap::threads::{pending, stored};
use crate::util::path_component::{AccountName, AccountRoot};

fn root(dir: &Path) -> AccountRoot {
	AccountName::new("alice")
		.expect("name")
		.root(dir)
		.expect("root")
}

fn hold_pending_lock(dir: &Path) -> std::fs::File {
	let holder = std::fs::File::options()
		.create(true)
		.truncate(false)
		.write(true)
		.open(file(dir, ".threads_pending_lock"))
		.expect("lock file");
	holder.lock().expect("lock");
	holder
}

// One worker: the task that releases the lock runs only if the wait hands the
// worker over.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_reader_waiting_for_the_lock_leaves_the_worker_to_other_tasks() {
	let (dir, crypto) = plain();
	append(dir.path(), &message("1", "Plan", ""), &crypto);
	let holder = hold_lock(dir.path());
	let path = dir.path().to_path_buf();
	let read = tokio::spawn(async move {
		let release = tokio::spawn(async move { drop(holder) });
		let read = Threads::current(&path, "alice", &crypto).map(drop);
		release.await.expect("release");
		read
	});
	read.await.expect("task").expect("read once released");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_delivery_arriving_while_the_lock_is_held_leaves_the_worker_to_other_tasks() {
	let (dir, crypto) = plain();
	let id = Uuid::now_v7();
	let holder = hold_lock(dir.path());
	let (path, key) = (dir.path().to_path_buf(), crypto.clone());
	tokio::spawn(async move {
		let release = tokio::spawn(async move { drop(holder) });
		let raw = message("1", "Plan", "");
		stored(&path, "alice", "INBOX", id, &raw, &key);
		release.await.expect("release");
	})
	.await
	.expect("task");
	assert_eq!(saved(dir.path(), id, &crypto), Some(id));
}

#[test]
fn a_delivery_waits_briefly_for_the_lock_and_a_reader_for_longer() {
	let (dir, crypto) = plain();
	append(dir.path(), &message("1", "Plan", ""), &crypto);
	let _holder = hold_lock(dir.path());
	let raw = message("2", "Plan", "");
	stored(dir.path(), "alice", "INBOX", Uuid::now_v7(), &raw, &crypto);
	assert_eq!(store::busy::LAST.get(), Some(Duration::from_millis(250)));
	assert!(Threads::current(dir.path(), "alice", &crypto).is_err());
	assert_eq!(store::busy::LAST.get(), Some(Duration::from_millis(1500)));
}

#[test]
fn a_copy_whose_note_cannot_be_taken_is_stored_and_joins_by_its_references() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let holder = hold_pending_lock(dir.path());
	let (done, copied) = mpsc::channel();
	let (path, key) = (dir.path().to_path_buf(), crypto.clone());
	std::thread::spawn(move || {
		let how = Arrival {
			date: None,
			filing: Filing::CopyOf(Uuid::now_v7()),
		};
		let raw = message("2", "Re: Plan", "<1@x>");
		let appended = mailbox::append_filed(&path, "alice", "INBOX", &[], how, &raw, &key);
		done.send(appended.map(|(id, _)| id)).expect("send");
	});
	let copy = copied
		.recv_timeout(Duration::from_secs(30))
		.expect("the wait for the lock of the notes ends")
		.expect("stored");
	drop(holder);
	let threads = Threads::current(dir.path(), "alice", &crypto).expect("threads");
	assert_eq!(threads.of(copy), Some(first));
}

#[test]
fn notes_taken_out_and_not_worked_on_are_found_by_the_next_drain() {
	let (dir, _) = plain();
	let root = root(dir.path());
	let notes: Vec<(Uuid, Uuid)> = (0..3).map(|_| (Uuid::now_v7(), Uuid::now_v7())).collect();
	let note = |(copy, source): (Uuid, Uuid)| {
		pending::note(&root, copy, source, &Wait::default()).expect("note");
	};
	note(notes[0]);
	// The process stops here: taken out, nothing recorded, nothing put back.
	pending::take(&root, &Wait::default()).expect("take");
	note(notes[1]);
	// And once more, with notes in both files.
	pending::take(&root, &Wait::default()).expect("take again");
	note(notes[2]);
	let mut seen = Vec::new();
	pending::drain(&root, &Wait::default(), |copy, source| {
		seen.push((copy, source));
		Ok(false)
	})
	.expect("drain");
	assert_eq!(seen, notes);
	assert!(!file(dir.path(), ".threads_pending_taken").exists());
}

#[test]
fn a_note_is_taken_while_a_drain_works_and_is_kept() {
	let (dir, _) = plain();
	let root = root(dir.path());
	let (first, second) = (
		(Uuid::now_v7(), Uuid::now_v7()),
		(Uuid::now_v7(), Uuid::now_v7()),
	);
	pending::note(&root, first.0, first.1, &Wait::default()).expect("note");
	pending::drain(&root, &Wait::default(), |_, _| {
		pending::note(&root, second.0, second.1, &Wait::default())?;
		Ok(true)
	})
	.expect("the lock of the notes is free during the work");
	let mut seen = Vec::new();
	pending::drain(&root, &Wait::default(), |copy, source| {
		seen.push((copy, source));
		Ok(true)
	})
	.expect("drain");
	assert_eq!(seen, [first, second]);
}

#[test]
fn a_copy_waits_briefly_to_note_its_source() {
	let (dir, _) = plain();
	let _holder = hold_pending_lock(dir.path());
	crate::imap::threads::copied(dir.path(), "alice", "INBOX", Uuid::now_v7(), Uuid::now_v7());
	assert_eq!(store::busy::LAST.get(), Some(Duration::from_millis(250)));
}

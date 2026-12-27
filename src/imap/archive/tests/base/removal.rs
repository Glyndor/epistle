//! Folder removal tests: a folder that cannot be listed or locked is kept, and
//! a removal takes every message it can and announces only those.

use super::*;
use crate::imap::archive::remove_folder;
use crate::imap::changelog::{self, Change, Op};
use crate::imap::mailbox::journal;
use crate::util::fs_walk::rooted_write;

/// Make the mailbox `name` of alice and return its folder and messages dir.
fn folder(data_dir: &Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
	mailbox::create(data_dir, "alice", name).expect("create");
	let messages = mailbox::mailbox_dir(data_dir, "alice", name).expect("messages dir");
	let folder = messages.parent().expect("folder").to_path_buf();
	(folder, messages)
}

/// Write a message body straight into `messages`, as a delivery would name it.
fn write_message(messages: &Path, id: Uuid) {
	std::fs::write(
		messages.join(format!("{id}.eml")),
		b"Subject: hi\r\n\r\nbody\r\n",
	)
	.expect("write message");
}

/// The changes announced after `before`.
fn announced_since(account: &AccountRoot, before: &changelog::Position) -> Vec<Change> {
	let (_, entries) =
		changelog::since(account.as_path(), before.epoch, before.current).expect("since");
	entries.into_iter().map(|entry| entry.change).collect()
}

#[test]
fn removing_501_messages_with_zero_retention_takes_them_all() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	let ids: Vec<Uuid> = (0..501).map(|_| Uuid::now_v7()).collect();
	for id in &ids {
		write_message(&messages, *id);
	}
	let account = root(dir.path(), "alice");
	let before = changelog::current(account.as_path()).expect("current");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	result.expect("removal");
	let mut taken_sorted = taken.clone();
	taken_sorted.sort();
	let mut ids_sorted = ids.clone();
	ids_sorted.sort();
	assert_eq!(taken.len(), 501);
	assert_eq!(taken_sorted, ids_sorted);
	assert!(!folder.exists(), "the folder must be gone");
	let mut announced = announced_since(&account, &before);
	let mut expected: Vec<Change> = ids
		.iter()
		.map(|id| Change::email(Op::Destroyed, *id))
		.collect();
	announced.sort_by(|a, b| a.id.cmp(&b.id));
	expected.sort_by(|a, b| a.id.cmp(&b.id));
	assert_eq!(announced, expected);
}

#[test]
fn a_failed_archive_stops_the_removal_and_keeps_the_rest() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	for _ in 0..3 {
		write_message(&messages, Uuid::now_v7());
	}
	let account = root(dir.path(), "alice");
	// The listing order of the unchanged folder is the order of the removal.
	let ids = journal::message_ids(account.data_dir(), &messages).expect("list");
	assert_eq!(ids.len(), 3);
	// The sidecar of the second message cannot be written: a directory stands
	// where it goes.
	let archive = dir.path().join("accounts/alice/.archive");
	std::fs::create_dir_all(&archive).expect("archive dir");
	std::fs::create_dir(archive.join(format!("{}.deleted", ids[1]))).expect("blocker");
	let before = changelog::current(account.as_path()).expect("current");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 30, 1_000);

	assert!(result.is_err(), "the failed archive must be returned");
	assert_eq!(taken, vec![ids[0]]);
	assert!(folder.exists(), "the folder must stay");
	assert!(!messages.join(format!("{}.eml", ids[0])).exists());
	assert!(messages.join(format!("{}.eml", ids[1])).exists());
	assert!(messages.join(format!("{}.eml", ids[2])).exists());
	assert_eq!(
		announced_since(&account, &before),
		vec![Change::email(Op::Destroyed, ids[0])]
	);
}

#[test]
fn a_lock_path_that_is_a_directory_keeps_the_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	// No message is left, so the removal goes to the lock.
	std::fs::create_dir(messages.join(".modseq_lock")).expect("lock dir");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	assert!(result.is_err(), "a lock that cannot be taken is an error");
	assert!(taken.is_empty());
	assert!(folder.exists(), "the folder must stay");
}

#[test]
fn a_messages_path_that_is_a_file_is_not_taken_for_an_empty_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	std::fs::remove_dir_all(&messages).expect("drop new/ and its state files");
	std::fs::write(&messages, b"not a folder").expect("file in place of new/");
	let beside = folder.join("beside.txt");
	std::fs::write(&beside, b"kept").expect("sibling");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	assert!(
		result.is_err(),
		"a messages path that is a file is an error"
	);
	assert!(taken.is_empty());
	assert!(messages.is_file(), "the file must stay");
	assert!(beside.is_file(), "the sibling must stay");
}

#[test]
fn a_messages_path_that_is_a_symlink_is_not_taken_for_an_empty_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	std::fs::remove_dir_all(&messages).expect("drop new/ and its state files");
	let elsewhere = dir.path().join("elsewhere");
	std::fs::create_dir(&elsewhere).expect("target dir");
	let id = Uuid::now_v7();
	write_message(&elsewhere, id);
	std::os::unix::fs::symlink(&elsewhere, &messages).expect("symlink");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	assert!(result.is_err(), "a messages symlink is an error");
	assert!(taken.is_empty());
	assert!(folder.exists(), "the folder must stay");
	assert!(
		elsewhere.join(format!("{id}.eml")).is_file(),
		"nothing deleted"
	);
}

#[test]
fn a_folder_without_its_messages_dir_is_removed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	std::fs::remove_dir_all(&messages).expect("drop new/ and its state files");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	result.expect("removal");
	assert!(taken.is_empty());
	assert!(!folder.exists(), "the folder must be gone");
}

#[test]
fn deleting_a_mailbox_with_a_message_archives_it_under_its_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox::create(dir.path(), "alice", "Old").expect("create");
	let id = delivered(dir.path(), "alice", "Old", b"Subject: hi\r\n\r\nbody\r\n");
	let account = root(dir.path(), "alice");

	mailbox::delete(dir.path(), "alice", "Old", 30).expect("delete");

	let archived = archive::list(&account).expect("list");
	assert_eq!(archived.len(), 1);
	assert_eq!(archived[0].id, id);
	assert_eq!(archived[0].mailbox, "Old");
	assert!(!dir.path().join("accounts/alice/Old").exists());
}

#[test]
fn a_message_in_a_folder_is_archived_by_the_removal() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	let id = delivered(dir.path(), "alice", "Old", b"Subject: hi\r\n\r\nbody\r\n");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 30, 1_000);

	result.expect("removal");
	assert_eq!(taken, vec![id]);
	let archived = archive::list(&account).expect("list");
	assert_eq!(archived.len(), 1);
	assert_eq!(archived[0].id, id);
	assert!(!folder.exists());
}

/// Whether a process is blocked waiting for the file with this inode, as
/// `/proc/locks` lists a blocked request with `->` before its entry.
fn someone_waits_for(inode: u64) -> bool {
	let text = std::fs::read_to_string("/proc/locks").expect("/proc/locks");
	text.lines().any(|line| {
		line.contains("->")
			&& line.split_whitespace().any(|field| {
				field.matches(':').count() == 2
					&& field.rsplit(':').next() == Some(&inode.to_string())
			})
	})
}

/// Create `tmp` locked and rename it over `path`, so `path` names a new inode
/// that nobody can open before it is complete and locked.
fn replace_lock_file(data: &Path, tmp: &Path, path: &Path) -> std::fs::File {
	let file = rooted_write::open_lock(data, tmp).expect("new lock file");
	file.lock().expect("lock new file");
	rooted_write::rename(data, tmp, path).expect("replace lock file");
	file
}

/// Wait until `inode` has a blocked waiter, failing at the deadline instead of hanging.
fn wait_until_waited_for(inode: u64, what: &str) {
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
	while !someone_waits_for(inode) {
		assert!(std::time::Instant::now() < deadline, "{what}");
		std::thread::sleep(std::time::Duration::from_millis(1));
	}
}

/// Join a thread that is only known to finish, failing at the deadline instead of hanging.
fn join_before_deadline<T>(handle: std::thread::JoinHandle<T>, what: &str) -> T {
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
	while !handle.is_finished() {
		assert!(std::time::Instant::now() < deadline, "{what}");
		std::thread::sleep(std::time::Duration::from_millis(1));
	}
	handle.join().expect(what)
}

#[test]
fn a_replaced_lock_file_is_not_kept_by_a_waiter() {
	use std::os::unix::fs::MetadataExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let (_folder, messages) = folder(dir.path(), "Old");
	let account = root(dir.path(), "alice");
	let data = account.data_dir().to_path_buf();
	let path = messages.join(".modseq_lock");
	let tmp = messages.join(".modseq_next");
	let held = crate::imap::modseq::lock(&data, &messages).expect("first lock");
	let old_inode = std::fs::metadata(&path).expect("old lock file").ino();

	// Detached, so a failed wait below ends the test instead of blocking the scope.
	let waiter = {
		let (data, messages) = (data.clone(), messages.clone());
		std::thread::spawn(move || crate::imap::modseq::lock(&data, &messages))
	};
	// The waiter must open the old file and block on it before the swap.
	wait_until_waited_for(old_inode, "the waiter never blocked on the old lock file");
	let new_file = replace_lock_file(&data, &tmp, &path);
	let new_inode = std::fs::metadata(&path).expect("replacement").ino();
	assert_ne!(new_inode, old_inode, "the path must name the replacement");
	// Releasing the old file wakes the waiter, which must find the path changed and
	// block on the replacement instead of keeping the old file.
	drop(held);
	wait_until_waited_for(new_inode, "the waiter did not move to the replacement");
	assert!(
		!waiter.is_finished(),
		"the waiter kept a replaced lock file"
	);
	drop(new_file);
	let got = join_before_deadline(waiter, "waiter").expect("lock");
	let now = std::fs::metadata(&path).expect("path");
	assert_eq!(got.metadata().expect("held").dev(), now.dev());
	assert_eq!(got.metadata().expect("held").ino(), now.ino());
}

#[test]
fn a_lock_file_replaced_at_every_attempt_makes_the_waiter_give_up() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_folder, messages) = folder(dir.path(), "Old");
	let account = root(dir.path(), "alice");
	let data = account.data_dir().to_path_buf();
	let path = messages.join(".modseq_lock");
	let tmp = messages.join(".modseq_next");
	let mut held = crate::imap::modseq::lock(&data, &messages).expect("first lock");
	let counter_before = crate::imap::modseq::read_counter(&data, &messages);

	// Detached, so a failed deadline below ends the test instead of blocking a scope.
	let waiter = {
		let (data, messages) = (data.clone(), messages.clone());
		std::thread::spawn(move || crate::imap::modseq::lock(&data, &messages))
	};
	// Each round releases the file the waiter may be blocked on only after the
	// path already names its replacement, so every attempt finds a new inode.
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
	let mut rounds = 0_u32;
	while !waiter.is_finished() {
		assert!(
			std::time::Instant::now() < deadline,
			"the waiter never gave up"
		);
		let next = replace_lock_file(&data, &tmp, &path);
		drop(std::mem::replace(&mut held, next));
		rounds += 1;
		std::thread::sleep(std::time::Duration::from_millis(1));
	}
	// The waiter needs one released file per attempt, so at least eight rounds ran.
	assert!(rounds >= 8, "rounds: {rounds}");
	let error = join_before_deadline(waiter, "waiter").expect_err("replaced at every attempt");
	assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
	drop(held);
	assert_eq!(
		crate::imap::modseq::read_counter(&data, &messages),
		counter_before
	);
}

#[test]
fn a_mailbox_delete_waiting_on_its_lock_does_not_stall_the_runtime() {
	use std::os::unix::fs::MetadataExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	let account = root(dir.path(), "alice");
	let held = crate::imap::modseq::lock(account.data_dir(), &messages).expect("held lock");
	let lock_inode = held.metadata().expect("held lock metadata").ino();
	let runtime = tokio::runtime::Builder::new_multi_thread()
		.worker_threads(1)
		.enable_all()
		.build()
		.expect("runtime");
	let data_dir = dir.path().to_path_buf();
	let deletion = runtime.spawn(async move { mailbox::delete(&data_dir, "alice", "Old", 0) });

	// Only once the deletion is blocked on the lock does the runtime get its turn.
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
	while !someone_waits_for(lock_inode) {
		assert!(
			std::time::Instant::now() < deadline,
			"the deletion never blocked on the lock"
		);
		std::thread::yield_now();
	}
	let progressed = runtime.block_on(async {
		tokio::time::timeout(std::time::Duration::from_secs(10), tokio::spawn(async {}))
			.await
			.is_ok()
	});
	drop(held);
	let result = runtime.block_on(deletion).expect("deletion task");

	assert!(
		progressed,
		"another task on the runtime must run while a delete waits on its lock"
	);
	result.expect("deletion once the lock is free");
	assert!(!folder.exists(), "the folder must be gone");
}

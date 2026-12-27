//! The accounts the thread code is given by name: a name that is a path is
//! refused before any directory is made, and an account without a directory
//! has no threads.

use std::path::Path;

use super::*;
use crate::imap::threads::upgrade::{BATCH, PASS, id_of, is_finished};

#[test]
fn an_account_name_that_is_a_path_is_refused_before_a_directory_is_made() {
	let base = tempfile::tempdir().expect("tempdir");
	let data = base.path().join("data");
	std::fs::create_dir(&data).expect("data");
	let crypto = MessageCrypto::disabled();
	let refused = store::with(&data, "../escape", &crypto, &Wait::default(), |_| Ok(()));
	assert!(refused.is_err());
	assert!(!base.path().join("escape").exists());
	assert!(!data.join("escape").exists());
}

#[test]
fn an_account_listed_for_upgrade_without_a_directory_gets_none() {
	let (dir, crypto) = plain();
	upgrade(
		dir.path(),
		&["ghost".to_string()],
		&crypto,
		&std::sync::atomic::AtomicBool::new(false),
	);
	assert!(!dir.path().join("accounts").join("ghost").exists());
}

#[test]
fn a_bad_account_name_in_the_upgrade_is_skipped_and_the_next_account_is_upgraded() {
	let (dir, crypto) = plain();
	let root = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	forget_threads(dir.path());
	upgrade(
		dir.path(),
		&["../escape".to_string(), "alice".to_string()],
		&crypto,
		&std::sync::atomic::AtomicBool::new(false),
	);
	assert_eq!(saved(dir.path(), root, &crypto), Some(root));
	assert_eq!(saved(dir.path(), reply, &crypto), Some(root));
	assert!(!dir.path().join("escape").exists());
}

#[test]
fn an_account_with_no_directory_has_no_threads_and_none_are_made() {
	let (dir, crypto) = plain();
	let threads = Threads::current(dir.path(), "bob", &crypto).expect("threads");
	assert_eq!(threads.of(Uuid::now_v7()), None);
	assert!(!dir.path().join("accounts").join("bob").exists());
}

/// Two accounts: alice with `count` messages without a thread, bob with two.
fn two_accounts(count: usize) -> (tempfile::TempDir, MessageCrypto, Vec<Uuid>, Vec<Uuid>) {
	let (dir, crypto) = plain();
	std::fs::create_dir_all(dir.path().join("accounts/bob")).expect("mkdir");
	let alice_ids: Vec<Uuid> = (0..count)
		.map(|n| append(dir.path(), &message(&format!("a{n}"), "Plan", ""), &crypto))
		.collect();
	let bob_ids: Vec<Uuid> = (0..2)
		.map(|n| {
			mailbox::append(
				dir.path(),
				"bob",
				"INBOX",
				&[],
				&message(&format!("b{n}"), "Plan", ""),
				&crypto,
			)
			.expect("append")
		})
		.collect();
	for account in ["alice", "bob"] {
		for name in [".threads", ".thread_keys"] {
			let _ = std::fs::remove_file(dir.path().join("accounts").join(account).join(name));
		}
	}
	forget_cache();
	(dir, crypto, alice_ids, bob_ids)
}

/// How many of `ids` have no thread saved, read as after a restart.
fn threadless(dir: &Path, account: &str, ids: &[Uuid], crypto: &MessageCrypto) -> usize {
	forget_cache();
	store::with(dir, account, crypto, &Wait::default(), |store| {
		Ok(ids.iter().filter(|id| store.get(**id).is_none()).count())
	})
	.expect("threads")
}

fn finished_names(dir: &Path) -> Vec<String> {
	std::fs::read_to_string(dir.join("threads-upgraded"))
		.unwrap_or_default()
		.lines()
		.filter_map(|line| line.split_once(' '))
		.map(|(_, name)| name.to_string())
		.collect()
}

/// Make `accounts/<name>` a new folder with one message that has no thread,
/// as if the old folder had been removed and made again or copied back. The
/// old folder is moved away first, so the new one cannot reuse its inode.
fn remade_folder(dir: &Path, account: &str, crypto: &MessageCrypto) -> Uuid {
	let folder = dir.join("accounts").join(account);
	let old = dir.join("accounts").join(format!("{account}.old"));
	std::fs::rename(&folder, &old).expect("move the old folder");
	std::fs::create_dir(&folder).expect("make the new folder");
	forget_cache();
	let id = mailbox::append(
		dir,
		account,
		"INBOX",
		&[],
		&message("9", "Again", ""),
		crypto,
	)
	.expect("append");
	for name in [".threads", ".thread_keys"] {
		let _ = std::fs::remove_file(folder.join(name));
	}
	forget_cache();
	std::fs::remove_dir_all(&old).expect("remove the old folder");
	id
}

#[test]
fn every_account_is_upgraded_by_one_start_however_large_the_first_is() {
	let (dir, crypto, alice, bob) = two_accounts(PASS + BATCH + 1);
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade(
		dir.path(),
		&["alice".to_string(), "bob".to_string()],
		&crypto,
		&stop,
	);
	assert_eq!(
		threadless(dir.path(), "alice", &alice, &crypto),
		0,
		"alice has messages without a thread after one start"
	);
	assert_eq!(
		threadless(dir.path(), "bob", &bob, &crypto),
		0,
		"bob has messages without a thread after one start"
	);
	assert_eq!(finished_names(dir.path()), ["alice", "bob"]);
}

#[test]
fn a_start_stopped_in_the_first_account_finishes_neither_and_the_next_finishes_both() {
	use std::sync::atomic::{AtomicBool, Ordering};
	let (dir, crypto, alice, bob) = two_accounts(PASS + BATCH + 1);
	let stop = AtomicBool::new(false);
	let done = AtomicBool::new(false);
	let saved_file = dir.path().join("accounts/alice/.threads");
	std::thread::scope(|scope| {
		// Stop as soon as the first batch of the first account is saved.
		scope.spawn(|| {
			while !done.load(Ordering::Relaxed) {
				if std::fs::metadata(&saved_file).is_ok_and(|found| found.len() > 0) {
					stop.store(true, Ordering::Relaxed);
					break;
				}
				std::thread::sleep(std::time::Duration::from_millis(1));
			}
		});
		upgrade(
			dir.path(),
			&["alice".to_string(), "bob".to_string()],
			&crypto,
			&stop,
		);
		done.store(true, Ordering::Relaxed);
	});
	assert!(
		!finished_names(dir.path()).contains(&"alice".to_string()),
		"a stopped account was named finished"
	);
	assert!(
		!dir.path().join("accounts/bob/.threads").exists(),
		"the second account was touched by a stopped start"
	);
	assert!(
		threadless(dir.path(), "alice", &alice, &crypto) > 0,
		"the stop came too late to test a pass in the middle"
	);
	stop.store(false, Ordering::Relaxed);
	upgrade(
		dir.path(),
		&["alice".to_string(), "bob".to_string()],
		&crypto,
		&stop,
	);
	assert_eq!(threadless(dir.path(), "alice", &alice, &crypto), 0);
	assert_eq!(threadless(dir.path(), "bob", &bob, &crypto), 0);
	assert_eq!(finished_names(dir.path()), ["alice", "bob"]);
}

#[test]
fn an_account_without_a_folder_is_not_finished_and_is_upgraded_once_it_has_one() {
	let (dir, crypto) = plain();
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade(dir.path(), &["ghost".to_string()], &crypto, &stop);
	assert!(
		!finished_names(dir.path()).contains(&"ghost".to_string()),
		"an account with no folder was named finished"
	);
	std::fs::create_dir_all(dir.path().join("accounts/ghost")).expect("mkdir");
	let first = mailbox::append(
		dir.path(),
		"ghost",
		"INBOX",
		&[],
		&message("1", "Plan", ""),
		&crypto,
	)
	.expect("append");
	let reply = mailbox::append(
		dir.path(),
		"ghost",
		"INBOX",
		&[],
		&message("2", "Re: Plan", "<1@x>"),
		&crypto,
	)
	.expect("append");
	for name in [".threads", ".thread_keys"] {
		let _ = std::fs::remove_file(dir.path().join("accounts/ghost").join(name));
	}
	forget_cache();
	assert_eq!(threadless(dir.path(), "ghost", &[first, reply], &crypto), 2);
	upgrade(dir.path(), &["ghost".to_string()], &crypto, &stop);
	assert_eq!(threadless(dir.path(), "ghost", &[first, reply], &crypto), 0);
	assert!(finished_names(dir.path()).contains(&"ghost".to_string()));
}

/// A folder made unreadable for the test; it is made readable again on drop.
struct Unreadable(std::path::PathBuf);

impl Unreadable {
	fn of(path: std::path::PathBuf) -> Option<Self> {
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).ok()?;
		let guard = Unreadable(path);
		// As root every directory can be read: the test cannot run then.
		std::fs::read_dir(&guard.0).is_err().then_some(guard)
	}
}

impl Drop for Unreadable {
	fn drop(&mut self) {
		use std::os::unix::fs::PermissionsExt;
		let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
	}
}

#[test]
fn a_listing_that_fails_is_not_finished_and_the_next_start_completes_the_account() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	forget_threads(dir.path());
	let Some(_unreadable) = Unreadable::of(file(dir.path(), "new")) else {
		eprintln!("skipped: the test needs a folder that cannot be listed, not as root");
		return;
	};
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert!(
		!finished_names(dir.path()).contains(&"alice".to_string()),
		"an account whose folder could not be listed was named finished"
	);
	drop(_unreadable);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(saved(dir.path(), reply, &crypto), Some(first));
	assert!(finished_names(dir.path()).contains(&"alice".to_string()));
}

#[test]
fn a_finished_account_whose_folder_is_made_again_is_upgraded_again() {
	let (dir, crypto) = plain();
	let stop = std::sync::atomic::AtomicBool::new(false);
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("mkdir");
	let first = mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		&message("1", "Plan", ""),
		&crypto,
	)
	.expect("append");
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert!(finished_names(dir.path()).contains(&"alice".to_string()));
	let again = remade_folder(dir.path(), "alice", &crypto);
	assert_eq!(threadless(dir.path(), "alice", &[again], &crypto), 1);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(threadless(dir.path(), "alice", &[again], &crypto), 0);
	assert_eq!(threadless(dir.path(), "alice", &[first], &crypto), 1);
}

#[test]
fn a_finished_account_whose_folder_is_the_same_is_not_read_again() {
	let (dir, crypto) = plain();
	let stop = std::sync::atomic::AtomicBool::new(false);
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("mkdir");
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert!(finished_names(dir.path()).contains(&"alice".to_string()));
	let late = mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		&message("2", "Late", ""),
		&crypto,
	)
	.expect("append");
	for name in [".threads", ".thread_keys"] {
		let _ = std::fs::remove_file(dir.path().join("accounts/alice").join(name));
	}
	forget_cache();
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(
		threadless(dir.path(), "alice", &[late], &crypto),
		1,
		"a finished account with the same folder was read again"
	);
}

#[test]
fn a_finished_line_in_the_old_form_is_not_finished_and_is_rewritten_once_processed() {
	let (dir, crypto) = plain();
	let stop = std::sync::atomic::AtomicBool::new(false);
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("mkdir");
	let first = mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		&message("1", "Plan", ""),
		&crypto,
	)
	.expect("append");
	for name in [".threads", ".thread_keys"] {
		let _ = std::fs::remove_file(dir.path().join("accounts/alice").join(name));
	}
	forget_cache();
	std::fs::write(dir.path().join("threads-upgraded"), "alice\n").expect("write");
	assert_eq!(threadless(dir.path(), "alice", &[first], &crypto), 1);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(threadless(dir.path(), "alice", &[first], &crypto), 0);
	let text = std::fs::read_to_string(dir.path().join("threads-upgraded")).expect("read");
	assert_eq!(text.lines().count(), 1, "the old line was kept: {text:?}");
	assert!(
		text.lines()
			.next()
			.is_some_and(|line| line.split_once(' ').is_some_and(|(folder, name)| {
				name == "alice"
					&& folder
						.split('-')
						.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
			})),
		"the line was not rewritten with a folder id: {text:?}"
	);
}

#[test]
fn a_folder_with_the_same_inode_and_another_creation_time_is_not_finished() {
	let made = id_of(12345, Some(std::time::Duration::from_nanos(1_000)));
	let remade = id_of(12345, Some(std::time::Duration::from_nanos(2_000)));
	assert_eq!(made, "12345-1000");
	assert_eq!(remade, "12345-2000");
	assert_eq!(id_of(12345, None), "12345");
	let finished = std::collections::HashMap::from([("alice".to_string(), made.clone())]);
	assert!(is_finished(&finished, "alice", Some(made.as_str())));
	assert!(
		!is_finished(&finished, "alice", Some(remade.as_str())),
		"a folder made again on a reused inode was read as finished"
	);
	assert!(!is_finished(&finished, "alice", None));
}

#[test]
fn a_message_threaded_by_its_delivery_keeps_that_thread_in_the_background_pass() {
	let (dir, crypto) = plain();
	let stop = std::sync::atomic::AtomicBool::new(false);
	let parent = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	let before = saved(dir.path(), reply, &crypto);
	assert!(before.is_some(), "the delivery did not thread the reply");
	assert_eq!(before, saved(dir.path(), parent, &crypto));

	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);

	assert_eq!(saved(dir.path(), reply, &crypto), before);
	forget_cache();
	let records = store::with(dir.path(), "alice", &crypto, &Wait::default(), |store| {
		Ok(store.all().len())
	})
	.expect("threads");
	assert_eq!(records, 2, "the pass made a second record for a message");
}

#[test]
fn a_ledger_line_that_is_not_understood_is_ignored_and_the_account_is_read_again() {
	let (dir, crypto) = plain();
	let stop = std::sync::atomic::AtomicBool::new(false);
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let second = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	forget_threads(dir.path());
	std::fs::write(
		dir.path().join("threads-upgraded"),
		"not-a-number alice\n12345\n",
	)
	.expect("write");
	assert_eq!(
		threadless(dir.path(), "alice", &[first, second], &crypto),
		2
	);

	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);

	assert_eq!(
		threadless(dir.path(), "alice", &[first, second], &crypto),
		0
	);
	assert!(finished_names(dir.path()).contains(&"alice".to_string()));
}

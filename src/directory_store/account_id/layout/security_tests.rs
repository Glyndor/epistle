//! The container is never the folder of an account, only plain names are
//! joined to a path, and one deadline covers a whole pass.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::container::{Identity, prepare_container, same_directory};
use super::holder_tests::{data_dir, put};
use super::*;
use crate::smtp::quota::delivery_lock_for;

#[test]
fn one_directory_is_told_by_its_path_or_by_its_device_and_inode() {
	let (_guard, data) = data_dir();
	for name in ["a", "b"] {
		std::fs::create_dir(data.join(name)).expect("folder");
	}
	std::os::unix::fs::symlink("a", data.join("again")).expect("link");
	let of = |name: &str| Identity::of(&data.join(name)).expect("identity");

	assert!(same_directory(&of("a"), &of("again")));
	// A disk that folds case can resolve one directory to two spellings.
	let mut spelled = of("a");
	spelled.path = data.join("A");
	assert!(same_directory(&of("a"), &spelled));
	assert!(!same_directory(&of("a"), &of("b")));
}

#[test]
fn an_empty_account_folder_of_its_own_does_not_stop_the_container() {
	let (_guard, data) = data_dir();
	let accounts = data.join("accounts");
	std::fs::create_dir_all(accounts.join("alice")).expect("folder");

	assert!(prepare_container(&accounts).expect("prepare"));
	assert!(is_container(&accounts, BY_ID));
}

#[test]
fn a_name_that_is_not_one_plain_component_is_neither_joined_nor_removed() {
	let (_guard, data) = data_dir();
	let accounts = data.join("accounts");
	std::fs::create_dir_all(accounts.join("a/b")).expect("nested");
	std::fs::create_dir_all(data.join("outside")).expect("outside");
	put(&data.join("outside"), "kept");
	let names = [
		("../outside".to_string(), AccountId::new()),
		("a/b".to_string(), AccountId::new()),
	];

	assert!(!pending(&data, &names).expect("pending"));
	assert_eq!(adopt(&data, &names).expect("start"), 0);

	assert!(data.join("outside/new/kept.eml").is_file());
	assert!(accounts.join("a/b").is_dir());
	for name in [&names[0].1, &names[1].1] {
		let folder = accounts.join(BY_ID).join(name.to_string());
		assert!(std::fs::symlink_metadata(folder).is_err());
	}
}

#[test]
fn one_deadline_covers_every_account_and_the_next_start_goes_on() {
	let (_guard, data) = data_dir();
	let names = ["alice", "bob", "carol"];
	for name in names {
		put(&data.join("accounts").join(name), name);
	}
	let accounts = names.map(|name| (name.to_string(), AccountId::new()));
	let locks = names.map(|name| delivery_lock_for(&data, name));
	let held: Vec<_> = locks
		.iter()
		.map(|lock| lock.lock().expect("lock"))
		.collect();

	let begun = Instant::now();
	let moved = adopt_within(&data, &accounts, Duration::from_millis(500)).expect("start");

	assert_eq!(moved, 0);
	assert!(
		begun.elapsed() < Duration::from_millis(1400),
		"one wait each"
	);
	for name in names {
		assert!(!data.join("accounts").join(name).is_symlink());
	}
	drop(held);
	assert_eq!(
		adopt_within(&data, &accounts, Duration::ZERO).expect("late"),
		0
	);
	assert_eq!(adopt(&data, &accounts).expect("next start"), 3);
}

/// `alice` and `bob` moved, each with a set aside folder: hers holds a message
/// and its flags in the inbox, in `Work` and in `Work/Deep`, his one message.
/// The data directory and, for each, the account folder and the set aside one.
fn two_asides() -> (tempfile::TempDir, PathBuf, [(PathBuf, PathBuf); 2]) {
	let (guard, data) = data_dir();
	let accounts = ["alice", "bob"].map(|name| (name.to_string(), AccountId::new()));
	for (name, _) in &accounts {
		std::fs::create_dir_all(data.join("accounts").join(name)).expect("folder");
	}
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	let by_id = data.join("accounts").join(BY_ID);
	let folders = accounts.map(|(name, id)| {
		let aside = by_id.join(format!("{id}.aside-{}", uuid::Uuid::now_v7()));
		std::fs::create_dir(&aside).expect("aside");
		write_record(&aside, &name).expect("record");
		(by_id.join(id.to_string()), aside)
	});
	for below in ASIDE_MAILBOXES {
		let mailbox = folders[0].1.join(below);
		put(&mailbox, MESSAGE);
		std::fs::write(mailbox.join(format!("new/{MESSAGE}.flags")), "\\Seen").expect("flags");
	}
	put(&folders[1].1, MESSAGE);
	(guard, data, folders)
}

const MESSAGE: &str = "018f2f4e-9999-7222-8333-444455556666";

const ASIDE_MAILBOXES: [&str; 3] = ["", "folders/Work", "folders/Work&AC8-Deep"];

/// Whether each mailbox below `folder` holds the message and its flags.
fn holds_all(folder: &Path) -> bool {
	ASIDE_MAILBOXES.iter().all(|below| {
		let new = folder.join(below).join("new");
		["eml", "flags"]
			.iter()
			.all(|ext| new.join(format!("{MESSAGE}.{ext}")).is_file())
	})
}

#[test]
fn a_link_in_the_destination_of_a_set_aside_folder_is_not_followed() {
	for at in ["new", "folders", "folders/Work"] {
		let (_guard, data, [(alice, hers), (bob, his)]) = two_asides();
		let outside = data.join("outside");
		std::fs::create_dir(&outside).expect("outside");
		let link = alice.join(at);
		std::fs::create_dir_all(link.parent().expect("parent")).expect("parent");
		std::os::unix::fs::symlink(&outside, &link).expect("link");

		aside::redeliver(&data, &mut || false).expect("the pass goes on");

		let found = std::fs::read_dir(&outside).expect("outside").count();
		assert_eq!(found, 0, "{at}");
		assert!(holds_all(&hers), "{at}");
		assert!(bob.join(format!("new/{MESSAGE}.eml")).is_file(), "{at}");
		assert!(!his.exists(), "{at}");
	}
}

#[test]
fn a_set_aside_folder_is_handed_in_with_the_folders_its_account_lacks() {
	let (_guard, data, [(alice, hers), (bob, his)]) = two_asides();

	aside::redeliver(&data, &mut || false).expect("pass");

	assert!(holds_all(&alice));
	assert!(bob.join(format!("new/{MESSAGE}.eml")).is_file());
	assert!(!hers.exists() && !his.exists());
}

#[test]
fn the_journal_names_the_mailbox_and_not_its_directory() {
	use crate::imap::changelog::{self, Object};

	let (_guard, data, [(alice, hers), _]) = two_asides();
	put(&hers.join("folders/a&AC8-b"), MESSAGE);

	aside::redeliver(&data, &mut || false).expect("pass");

	assert!(
		alice
			.join(format!("folders/a&AC8-b/new/{MESSAGE}.eml"))
			.is_file()
	);
	let epoch = changelog::current(&alice).expect("journal").epoch;
	let (_, entries) = changelog::since(&alice, epoch, 0).expect("entries");
	let mailboxes: Vec<_> = entries
		.iter()
		.filter(|entry| entry.change.object == Object::Mailbox)
		.map(|entry| entry.change.id.as_str())
		.collect();
	assert!(mailboxes.contains(&"a/b"), "{mailboxes:?}");
	assert!(!mailboxes.contains(&"a&AC8-b"), "{mailboxes:?}");
}

#[test]
fn a_file_where_a_destination_folder_belongs_refuses_the_whole_set_aside_folder() {
	let (_guard, data, [(alice, hers), (bob, his)]) = two_asides();
	std::fs::create_dir_all(alice.join("folders")).expect("folders");
	std::fs::write(alice.join("folders/Work"), "not a folder").expect("file");

	aside::redeliver(&data, &mut || false).expect("the pass goes on");

	assert!(holds_all(&hers));
	assert!(!alice.join(format!("new/{MESSAGE}.eml")).exists());
	assert!(bob.join(format!("new/{MESSAGE}.eml")).is_file());
	assert!(!his.exists());
}

#[test]
fn a_linked_folder_of_a_set_aside_folder_is_not_followed() {
	let (_guard, data, [(alice, hers), _]) = two_asides();
	let outside = data.join("outside");
	put(&outside, MESSAGE);
	std::fs::remove_dir_all(hers.join("folders/Work")).expect("folder");
	std::os::unix::fs::symlink(&outside, hers.join("folders/Work")).expect("link");

	aside::redeliver(&data, &mut || false).expect("the pass goes on");

	assert!(outside.join(format!("new/{MESSAGE}.eml")).is_file());
	assert!(!alice.join("folders/Work").exists());
	assert!(alice.join(format!("new/{MESSAGE}.eml")).is_file());
	assert!(hers.join("folders/Work").is_symlink());
}

#[test]
fn a_directory_that_holds_no_mailbox_stays_with_its_message() {
	let (_guard, data, [(alice, hers), _]) = two_asides();
	let stray = "folders/Work&AC8-";
	put(&hers.join(stray), MESSAGE);

	aside::redeliver(&data, &mut || false).expect("the pass goes on");

	assert!(
		hers.join(stray)
			.join(format!("new/{MESSAGE}.eml"))
			.is_file()
	);
	assert!(!alice.join(stray).exists());
	assert!(holds_all(&alice));
}

#[test]
fn linked_messages_of_a_set_aside_folder_are_neither_read_nor_moved() {
	let (_guard, data, [(alice, hers), _]) = two_asides();
	let outside = data.join("outside");
	put(&outside, MESSAGE);
	for linked in ["new", "folders/Work/new"] {
		std::fs::remove_dir_all(hers.join(linked)).expect("messages");
		std::os::unix::fs::symlink(outside.join("new"), hers.join(linked)).expect("link");
	}

	aside::redeliver(&data, &mut || false).expect("the pass goes on");

	assert!(outside.join(format!("new/{MESSAGE}.eml")).is_file());
	assert!(!alice.join(format!("new/{MESSAGE}.eml")).exists());
	assert!(!alice.join("folders/Work").exists());
	assert!(hers.join("new").is_symlink());
	assert!(hers.join("folders/Work/new").is_symlink());
}

#[test]
fn the_owner_of_the_tree_is_that_of_accounts_unless_it_is_root() {
	for (accounts, account, expected) in [
		((990, "accounts"), (991, "account"), "accounts"),
		((990, "accounts"), (0, "account"), "accounts"),
		((0, "accounts"), (991, "account"), "account"),
		((0, "accounts"), (0, "account"), "accounts"),
	] {
		let owner = aside::owner_of_the_tree(&accounts, Some(&account), |of| of.0);
		assert_eq!(owner.1, expected, "{accounts:?} {account:?}");
	}
	let alone = (0, "accounts");
	assert_eq!(aside::owner_of_the_tree(&alone, None, |of| of.0), &alone);
}

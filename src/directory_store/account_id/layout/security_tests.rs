//! The container is never the folder of an account, only plain names are
//! joined to a path, and one deadline covers a whole pass.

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

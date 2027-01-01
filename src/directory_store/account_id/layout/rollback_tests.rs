//! Tests for how long the way back waits for the lock of each account.

use std::sync::{Mutex, mpsc};
use std::time::Duration;

use super::holder_tests::{data_dir, open, put};
use super::window::Window;
use super::{BY_ID, adopt, give_back_within, left_under_by_id};
use crate::directory_store::DynamicAccount;

#[test]
fn a_set_aside_folder_with_mail_alone_still_counts_as_left() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	store
		.add(DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add");
	std::fs::create_dir_all(data.join("accounts/alice")).expect("folder");
	let accounts = store.accounts_with_ids();
	assert_eq!(adopt(&data, &accounts).expect("move"), 1);
	let by_id = data.join("accounts").join(BY_ID);
	let folder = by_id.join(accounts[0].1.to_string());
	let aside = by_id.join(format!("{}.aside-{}", accounts[0].1, uuid::Uuid::now_v7()));
	std::fs::rename(&folder, &aside).expect("set aside");
	put(&aside, "kept");

	let left = left_under_by_id(&data).expect("look");

	assert_eq!(left.len(), 1, "{left:?}");
	assert!(aside.join("new/kept.eml").is_file());
}

#[test]
fn a_window_for_each_account_has_no_deadline_to_run_out() {
	let lock = Mutex::new(());
	let mut window = Window::each(Duration::from_millis(20));
	std::thread::sleep(Duration::from_millis(40));

	assert!(!window.expired());
	assert!(window.hold(&lock).is_some());
}

#[test]
fn waits_that_add_up_to_more_than_one_do_not_cut_a_rollback() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let names = ["alice", "bob"];
	for name in names {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: "$argon2id$placeholder".to_string(),
				..DynamicAccount::default()
			})
			.expect("add");
		put(&data.join("accounts").join(name), name);
	}
	assert_eq!(adopt(&data, &store.accounts_with_ids()).expect("move"), 2);
	for name in names {
		std::fs::remove_file(data.join("accounts").join(name)).expect("unlink");
	}

	// Each lock is let go within one wait of being asked for, the second only
	// after more than one wait since the rollback began.
	let (taken, wait_for) = mpsc::channel();
	let holders: Vec<_> = [("alice", 1200), ("bob", 2400)]
		.map(|(name, millis)| {
			let lock = crate::smtp::quota::delivery_lock_for(&data, name);
			let taken = taken.clone();
			std::thread::spawn(move || {
				let _held = lock.lock().expect("lock");
				taken.send(()).expect("taken");
				std::thread::sleep(Duration::from_millis(millis));
			})
		})
		.into_iter()
		.collect();
	for _ in names {
		wait_for.recv().expect("held");
	}

	give_back_within(&data, Duration::from_secs(2)).expect("back");

	for holder in holders {
		holder.join().expect("holder");
	}
	assert!(left_under_by_id(&data).expect("left").is_empty());
	for name in names {
		let at = data.join("accounts").join(name);
		assert!(at.join(format!("new/{name}.eml")).is_file());
	}
}

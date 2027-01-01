//! A pass out of time leaves what it has not reached, and the next one does it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::holder_tests::{data_dir, put};
use super::*;

/// The messages in the inbox and in `Work` under the account folder `folder`.
fn messages(folder: &Path) -> Vec<String> {
	let mut found: Vec<String> = ["new", "folders/Work/new"]
		.iter()
		.filter_map(|below| std::fs::read_dir(folder.join(below)).ok())
		.flat_map(|entries| entries.flatten())
		.filter_map(|entry| entry.file_name().into_string().ok())
		.filter(|file| file.ends_with(".eml"))
		.collect();
	found.sort();
	found
}

/// What [`with_aside`] leaves on disk, in the order its comment names it.
type Moved = (
	tempfile::TempDir,
	PathBuf,
	[(String, AccountId); 1],
	PathBuf,
	PathBuf,
	Vec<String>,
);

/// `alice` moved, with a set aside folder that holds two messages in the inbox
/// and one in `Work`: the data directory, the account, its folder, the set
/// aside one and the three file names.
fn with_aside() -> Moved {
	let (guard, data) = data_dir();
	std::fs::create_dir_all(data.join("accounts/alice")).expect("folder");
	let accounts = [("alice".to_string(), AccountId::new())];
	assert_eq!(adopt(&data, &accounts).expect("move"), 1);
	let by_id = data.join("accounts").join(BY_ID);
	let folder = by_id.join(accounts[0].1.to_string());
	let aside = by_id.join(format!("{}.aside-{}", accounts[0].1, uuid::Uuid::now_v7()));
	std::fs::create_dir_all(&aside).expect("aside");
	write_record(&aside, "alice").expect("record");
	let ids: Vec<_> = (0..3).map(|_| uuid::Uuid::now_v7().to_string()).collect();
	put(&aside, &ids[0]);
	put(&aside, &ids[1]);
	put(&aside.join("folders/Work"), &ids[2]);
	let mut files: Vec<_> = ids.iter().map(|id| format!("{id}.eml")).collect();
	files.sort();
	(guard, data, accounts, folder, aside, files)
}

fn all_of(folder: &Path, aside: &Path) -> Vec<String> {
	let mut all = messages(folder);
	all.extend(messages(aside));
	all.sort();
	all
}

#[test]
fn a_pass_past_its_deadline_leaves_a_set_aside_folder_to_the_next() {
	let (_guard, data, accounts, folder, aside, files) = with_aside();

	adopt_within(&data, &accounts, Duration::ZERO).expect("late");

	assert_eq!(messages(&aside), files);
	assert!(messages(&folder).is_empty());
	assert!(pending(&data, &accounts).expect("pending"));

	adopt(&data, &accounts).expect("next start");

	assert_eq!(messages(&folder), files);
	assert!(!aside.exists());
}

#[test]
fn a_redelivery_stops_between_two_messages_and_delivers_each_once() {
	let (_guard, data, accounts, folder, aside, files) = with_aside();
	// Time for the folder and for one message.
	let mut asked = 0;

	aside::redeliver(&data, &mut || {
		asked += 1;
		asked > 2
	})
	.expect("late");

	assert_eq!(messages(&folder).len(), 1);
	assert_eq!(all_of(&folder, &aside), files);

	adopt(&data, &accounts).expect("next start");

	assert_eq!(messages(&folder), files);
	assert!(!aside.exists());
}

#[test]
fn a_relink_past_the_deadline_is_completed_by_the_next_pass() {
	let (_guard, data) = data_dir();
	let names = ["alice", "bob"];
	for name in names {
		put(&data.join("accounts").join(name), name);
	}
	let accounts = names.map(|name| (name.to_string(), AccountId::new()));
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	for name in names {
		std::fs::remove_file(data.join("accounts").join(name)).expect("unlink");
	}

	adopt_within(&data, &accounts, Duration::ZERO).expect("late");

	for name in names {
		let at = data.join("accounts").join(name);
		assert!(std::fs::symlink_metadata(at).is_err());
	}

	adopt(&data, &accounts).expect("next start");

	for name in names {
		let at = data.join("accounts").join(name);
		assert!(at.join(format!("new/{name}.eml")).is_file());
	}
}

#[test]
fn a_late_pass_leaves_a_real_folder_in_place_of_the_link_to_the_next() {
	let (_guard, data) = data_dir();
	// Redelivery takes only the files named as stored messages are.
	let ids = [uuid::Uuid::now_v7(), uuid::Uuid::now_v7()].map(|id| id.to_string());
	let [first, second] = ids.clone().map(|id| format!("{id}.eml"));
	put(&data.join("accounts/alice"), &ids[0]);
	let accounts = [("alice".to_string(), AccountId::new())];
	assert_eq!(adopt(&data, &accounts).expect("move"), 1);
	let at = data.join("accounts/alice");
	std::fs::remove_file(&at).expect("unlink");
	put(&at, &ids[1]);

	assert_eq!(
		adopt_within(&data, &accounts, Duration::ZERO).expect("late"),
		0
	);

	assert!(std::fs::symlink_metadata(&at).expect("folder").is_dir());
	assert_eq!(messages(&at), std::slice::from_ref(&second));

	adopt(&data, &accounts).expect("next start");

	assert!(std::fs::symlink_metadata(&at).expect("link").is_symlink());
	let mut both = [first, second];
	both.sort();
	assert_eq!(messages(&at), both);
}

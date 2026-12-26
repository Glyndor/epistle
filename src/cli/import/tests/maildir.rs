//! The Maildir import: a message that goes past the limit is refused, named
//! by its path, and the rest of the folder is imported.

use super::*;
use std::process::ExitCode;

/// The limit the tests import with.
const LIMIT: usize = 4096;

/// A `cur` directory that is a link to nothing is a failure, named by its path:
/// the folder cannot be read, and the import says so rather than passing for an
/// empty folder.
#[cfg(unix)]
#[test]
fn a_dangling_link_for_the_cur_directory_is_a_failure() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(&maildir).expect("mkdir");
	std::os::unix::fs::symlink(dir.path().join("nowhere"), maildir.join("cur")).expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a cur directory that cannot be read is a failure"
	);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 1);
	let name = json["failed_entries"][0]["name"]
		.as_str()
		.expect("the folder is named");
	assert!(name.ends_with("cur"), "the folder is named: {name}");
}

/// A message that is a link to nothing is a failure, named by its path, and
/// the message beside it is still imported.
#[cfg(unix)]
#[test]
fn a_dangling_link_for_a_message_is_a_failure_and_the_rest_is_imported() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::fs::write(
		maildir.join("cur").join("small"),
		"Subject: small\n\nbody\n",
	)
	.expect("write");
	std::os::unix::fs::symlink(dir.path().join("nowhere"), maildir.join("cur").join("gone"))
		.expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a message that cannot be read is a failure"
	);
	assert_eq!(
		stored(dir.path()).len(),
		1,
		"the message that fits is imported"
	);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 1);
	let name = json["failed_entries"][0]["name"]
		.as_str()
		.expect("the message is named");
	assert!(name.ends_with("gone"), "the message is named: {name}");
}

#[test]
fn a_maildir_file_over_the_limit_is_refused_and_named() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::fs::write(
		maildir.join("cur").join("small"),
		"Subject: small\n\nbody\n",
	)
	.expect("write");
	std::fs::write(maildir.join("cur").join("big"), "b".repeat(LIMIT + 1)).expect("write");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::FAILURE, "a file over the limit is an error");
	let stored = stored(dir.path());
	assert_eq!(stored.len(), 1, "the file that fits is imported");
	assert!(String::from_utf8_lossy(&stored[0]).contains("body"));
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["imported"], 1);
	assert_eq!(json["rejected"], 1);
	let name = json["rejected_entries"][0]["name"]
		.as_str()
		.expect("the refused file is named");
	assert!(name.ends_with("big"), "the refused file is named: {name}");
	assert_eq!(json["rejected_entries"][0]["limit"], LIMIT as u64);
}

#[test]
fn a_maildir_file_over_the_limit_is_not_read_whole() {
	// The file is much bigger than the limit: the import stops at the
	// limit and never holds the rest of it.
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::fs::write(maildir.join("cur").join("big"), "b".repeat(8 * 1024 * 1024)).expect("write");
	let (code, peak) = crate::sieve::test_peak_bytes(|| {
		run_maildir(
			dir.path(),
			"alice",
			&crate::storage::MessageCrypto::disabled(),
			&maildir,
			false,
			LIMIT,
			&mut std::io::sink(),
		)
	});
	assert_eq!(code, ExitCode::FAILURE);
	assert!(
		peak < 1024 * 1024,
		"the import must not hold the file it refuses: {peak} bytes"
	);
}

#[test]
fn a_maildir_message_the_store_refuses_is_named_and_the_folder_is_finished() {
	let dir = account_dir();
	std::fs::write(
		dir.path().join("accounts").join("alice").join("new"),
		b"not a directory",
	)
	.expect("write");
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::fs::write(maildir.join("cur").join("one"), "Subject: one\n\nbody\n").expect("write");
	std::fs::write(maildir.join("cur").join("two"), "Subject: two\n\nbody\n").expect("write");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a message the store refuses is an error"
	);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 2, "both messages are counted");
	for entry in json["failed_entries"].as_array().expect("array") {
		let name = entry["name"].as_str().expect("the failed message is named");
		assert!(
			name.ends_with("one") || name.ends_with("two"),
			"the failed message is named: {name}"
		);
	}
}

/// A name that carries an escape is shown escaped: a Maildir can carry a name
/// that would move the cursor of the terminal the refusal is printed on.
#[cfg(unix)]
#[test]
fn a_name_with_control_characters_is_escaped() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::os::unix::fs::symlink(
		dir.path().join("nowhere"),
		maildir.join("cur").join("gone\u{1b}[2J"),
	)
	.expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::FAILURE);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	let name = json["failed_entries"][0]["name"]
		.as_str()
		.expect("the entry is named");
	assert!(
		name.contains("\\u{1b}") && !name.contains('\u{1b}'),
		"the escape is shown escaped, not raw: {name:?}"
	);
}

/// A link in a Maildir that leads to a file outside it is refused and named,
/// and the file it points at is not read or stored.
#[cfg(unix)]
#[test]
fn a_link_that_leads_outside_the_maildir_is_refused_and_its_target_is_not_stored() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	let outside = dir.path().join("outside.eml");
	std::fs::write(&outside, "Subject: outside\n\nbody\n").expect("write");
	std::os::unix::fs::symlink(&outside, maildir.join("cur").join("1:2,S")).expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a link out of the Maildir was followed"
	);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 1);
	assert_eq!(json["imported"], 0, "the target of the link was stored");
}

/// A link that stays inside the Maildir is followed and its message imported.
#[cfg(unix)]
#[test]
fn a_link_that_stays_inside_the_maildir_is_imported() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::fs::create_dir_all(maildir.join("new")).expect("mkdir");
	let real = maildir.join("cur").join("real");
	std::fs::write(&real, "Subject: real\n\nbody\n").expect("write");
	std::os::unix::fs::symlink(&real, maildir.join("new").join("linked")).expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["imported"], 2, "the linked message was not imported");
	assert_eq!(json["failed"], 0);
}

/// A `cur` that is a regular file is a failure naming `cur`, not an empty
/// folder, and the `new` messages beside it are still imported.
#[test]
fn a_cur_that_is_a_regular_file_is_a_failure_and_new_is_still_imported() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("new")).expect("mkdir");
	std::fs::write(maildir.join("cur"), "not a folder").expect("write");
	std::fs::write(maildir.join("new").join("one"), "Subject: one\n\nbody\n").expect("write");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::FAILURE);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 1);
	assert_eq!(json["imported"], 1);
	let name = json["failed_entries"][0]["name"].as_str().expect("named");
	assert!(name.ends_with("cur"), "the failure names cur: {name}");
}

/// An account name that leaves the data directory is refused before anything
/// is read or created.
#[test]
fn an_account_name_that_leaves_the_data_dir_is_refused_and_nothing_is_created() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(&data).expect("data");
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("cur")).expect("mkdir");
	std::fs::write(maildir.join("cur").join("one"), "Subject: one\n\nbody\n").expect("write");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		&data,
		"../escape",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::FAILURE);
	assert!(
		!dir.path().join("escape").exists(),
		"a folder was created outside the data dir"
	);
	assert!(
		!data.join("accounts").exists(),
		"the account tree was created"
	);
}

/// Many Maildir++ folders are all imported, each into its own mailbox, with
/// the folders read by a fixed number of threads.
#[test]
fn many_folders_are_all_imported_into_their_own_mailboxes() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	for index in 0..12 {
		let cur = maildir.join(format!(".F{index}")).join("cur");
		std::fs::create_dir_all(&cur).expect("mkdir");
		std::fs::write(cur.join("m"), "Subject: m\n\nbody\n").expect("write");
	}
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["imported"], 12);
}

/// A Maildir++ subfolder that is a link out of the Maildir is refused and named,
/// and the messages behind it are not read.
#[cfg(unix)]
#[test]
fn a_folder_link_that_leads_outside_the_maildir_is_refused_and_not_read() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(&maildir).expect("mkdir");
	let outside = dir.path().join("outside");
	std::fs::create_dir_all(outside.join("cur")).expect("mkdir");
	std::fs::write(outside.join("cur").join("m"), "Subject: m\n\nbody\n").expect("write");
	std::os::unix::fs::symlink(&outside, maildir.join(".Out")).expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a folder link out of the Maildir was followed"
	);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 1);
	assert_eq!(
		json["imported"], 0,
		"a message behind the folder link was stored"
	);
}

/// A `cur` that is a link out of the Maildir is refused and named, and the `new`
/// messages beside it are still imported.
#[cfg(unix)]
#[test]
fn a_cur_link_that_leads_outside_the_maildir_is_refused_and_new_is_imported() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	std::fs::create_dir_all(maildir.join("new")).expect("mkdir");
	let outside = dir.path().join("outside");
	std::fs::create_dir_all(&outside).expect("mkdir");
	std::fs::write(outside.join("m"), "Subject: m\n\nbody\n").expect("write");
	std::os::unix::fs::symlink(&outside, maildir.join("cur")).expect("link");
	std::fs::write(maildir.join("new").join("one"), "Subject: one\n\nbody\n").expect("write");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::FAILURE);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(json["failed"], 1);
	assert_eq!(
		json["imported"], 1,
		"the message behind the cur link was stored"
	);
	let name = json["failed_entries"][0]["name"].as_str().expect("named");
	assert!(name.ends_with("cur"), "the failure names cur: {name}");
}

/// Folder and `cur` links that stay inside the Maildir are followed and imported.
#[cfg(unix)]
#[test]
fn folder_and_cur_links_that_stay_inside_the_maildir_are_imported() {
	let dir = account_dir();
	let maildir = dir.path().join("maildir");
	let store = maildir.join("store");
	std::fs::create_dir_all(store.join("cur")).expect("mkdir");
	std::fs::write(store.join("cur").join("m"), "Subject: m\n\nbody\n").expect("write");
	std::os::unix::fs::symlink(&store, maildir.join(".Inside")).expect("link");
	let mut out: Vec<u8> = Vec::new();
	let code = run_maildir(
		dir.path(),
		"alice",
		&crate::storage::MessageCrypto::disabled(),
		&maildir,
		true,
		LIMIT,
		&mut out,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(
		json["imported"], 1,
		"the message behind the inside link was not imported"
	);
	assert_eq!(json["failed"], 0);
}

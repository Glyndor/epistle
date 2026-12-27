//! A restore over a mailbox that kept receiving mail gives the folder a new
//! UIDVALIDITY when the restored UID counter would hand out UIDs again.

use super::{check_state_sizes, lay_files};

#[test]
fn a_restore_whose_counter_would_go_back_gives_the_folder_a_new_uidvalidity() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"150").expect("live counter");
	std::fs::write(folder.join(".uidvalidity"), b"1700000001").expect("live validity");
	let entries = vec![
		(
			"data/accounts/alice/folders/Sent/new/.uidnext".to_string(),
			0o600,
			b"100".to_vec(),
		),
		(
			"data/accounts/alice/folders/Sent/new/.uidvalidity".to_string(),
			0o600,
			b"1700000001".to_vec(),
		),
	];
	lay_files(&entries, data.path()).expect("lay");
	assert_eq!(
		std::fs::read_to_string(folder.join(".uidnext")).expect("counter"),
		"100"
	);
	let validity: u32 = std::fs::read_to_string(folder.join(".uidvalidity"))
		.expect("validity")
		.trim()
		.parse()
		.expect("number");
	assert!(
		validity > 1_700_000_001,
		"UIDs the clients hold must not name other messages: validity {validity}"
	);
}

#[test]
fn a_restore_whose_counter_does_not_go_back_keeps_the_archived_validity() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"100").expect("live counter");
	std::fs::write(folder.join(".uidvalidity"), b"1700000001").expect("live validity");
	let entries = vec![
		(
			"data/accounts/alice/folders/Sent/new/.uidnext".to_string(),
			0o600,
			b"120".to_vec(),
		),
		(
			"data/accounts/alice/folders/Sent/new/.uidvalidity".to_string(),
			0o600,
			b"1700000001".to_vec(),
		),
	];
	lay_files(&entries, data.path()).expect("lay");
	assert_eq!(
		std::fs::read_to_string(folder.join(".uidvalidity")).expect("validity"),
		"1700000001"
	);
}

/// The archive of a folder whose counter goes back. With `blocked`, a member
/// follows the counter and cannot be written where a directory stands in its
/// place; the UIDVALIDITY comes after it.
fn entries(blocked: bool) -> Vec<(String, u32, Vec<u8>)> {
	let folder = "data/accounts/alice/folders/Sent/new";
	let mut entries = vec![(format!("{folder}/.uidnext"), 0o600, b"100".to_vec())];
	if blocked {
		entries.push((format!("{folder}/blocked"), 0o600, b"x".to_vec()));
	}
	entries.push((
		format!("{folder}/.uidvalidity"),
		0o600,
		b"1700000001".to_vec(),
	));
	entries
}

fn validity_in(folder: &std::path::Path) -> u32 {
	std::fs::read_to_string(folder.join(".uidvalidity"))
		.expect("validity")
		.trim()
		.parse()
		.expect("number")
}

#[test]
fn a_failed_restore_that_lowered_a_counter_leaves_a_new_uidvalidity_behind() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"150").expect("live counter");
	std::fs::write(folder.join(".uidvalidity"), b"1700000001").expect("live validity");
	std::fs::create_dir(folder.join("blocked")).expect("blocker");
	assert!(
		lay_files(&entries(true), data.path()).is_err(),
		"the member cannot replace a directory"
	);
	assert!(
		validity_in(&folder) > 1_700_000_001,
		"the counter was lowered before the failure, so the validity moved with it"
	);
}

#[test]
fn a_rerun_after_a_failed_restore_still_moves_the_uidvalidity() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"150").expect("live counter");
	std::fs::write(folder.join(".uidvalidity"), b"1700000001").expect("live validity");
	std::fs::create_dir(folder.join("blocked")).expect("blocker");
	assert!(lay_files(&entries(true), data.path()).is_err());
	let first = validity_in(&folder);
	lay_files(&entries(false), data.path()).expect("the rerun");
	assert!(
		validity_in(&folder) > first,
		"the counter is already 100, so the rerun must keep the new validity, not the archived one"
	);
}

/// A live counter that cannot be read stops the restore before the archived
/// counter is renamed over it, because the restore cannot tell whether the
/// folder's UIDs would go back. Root reads any file, so there is nothing to
/// check when the read succeeds.
#[test]
fn an_unreadable_live_counter_stops_the_restore_before_it_is_lowered() {
	use std::os::unix::fs::PermissionsExt;
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	let counter = folder.join(".uidnext");
	std::fs::write(&counter, b"150").expect("live counter");
	std::fs::set_permissions(&counter, std::fs::Permissions::from_mode(0o000)).expect("unreadable");
	if std::fs::read(&counter).is_ok() {
		return;
	}
	let entries = vec![(
		"data/accounts/alice/folders/Sent/new/.uidnext".to_string(),
		0o600,
		b"100".to_vec(),
	)];
	let refused = lay_files(&entries, data.path());
	std::fs::set_permissions(&counter, std::fs::Permissions::from_mode(0o600)).expect("readable");
	assert!(
		refused.is_err(),
		"a counter that cannot be read stops the restore"
	);
	assert_eq!(
		std::fs::read_to_string(&counter).expect("counter"),
		"150",
		"the live counter is not lowered"
	);
}

/// The archive entry of `.uidnext` in the folder the tests share.
fn counter_entry(bytes: Vec<u8>) -> (String, u32, Vec<u8>) {
	(
		"data/accounts/alice/folders/Sent/new/.uidnext".to_string(),
		0o600,
		bytes,
	)
}

#[test]
fn a_counter_that_goes_back_with_no_validity_on_disk_gets_a_new_one() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"150").expect("live counter");
	lay_files(&[counter_entry(b"100".to_vec())], data.path()).expect("lay");
	assert_eq!(
		std::fs::read_to_string(folder.join(".uidnext")).expect("counter"),
		"100"
	);
	assert!(
		validity_in(&folder) > 0,
		"a counter that went back left no UIDVALIDITY"
	);
}

#[test]
fn an_archived_counter_that_is_not_a_number_is_refused_and_the_live_one_stays() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"150").expect("live counter");
	let result = lay_files(&[counter_entry(b"abc".to_vec())], data.path());
	assert!(
		result.is_err(),
		"a counter that is not a number was laid down"
	);
	assert_eq!(
		std::fs::read_to_string(folder.join(".uidnext")).expect("counter"),
		"150"
	);
}

#[test]
fn an_archived_counter_past_the_limit_is_refused_and_the_live_one_stays() {
	let data = tempfile::tempdir().expect("tempdir");
	let folder = data.path().join("accounts/alice/folders/Sent/new");
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".uidnext"), b"150").expect("live counter");
	let result = lay_files(&[counter_entry(vec![b'1'; 65])], data.path());
	let message = result.expect_err("an oversized counter was laid down");
	assert!(message.to_string().contains("too large"), "{message}");
	assert_eq!(
		std::fs::read_to_string(folder.join(".uidnext")).expect("counter"),
		"150"
	);
}

#[test]
fn the_size_check_refuses_a_counter_or_validity_past_the_limit_before_anything_is_written() {
	let folder = "data/accounts/alice/folders/Sent/new";
	let cases = [
		(format!("{folder}/.uidnext"), 64, true),
		(format!("{folder}/.uidnext"), 65, false),
		(format!("{folder}/.uidvalidity"), 65, false),
		(format!("{folder}/other"), 65, true),
	];
	for (name, size, fine) in cases {
		let members = [(name.as_str(), size)];
		assert_eq!(
			check_state_sizes(&members).is_ok(),
			fine,
			"{name} of {size} bytes"
		);
	}
}

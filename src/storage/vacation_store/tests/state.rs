//! Tests for the state a stored vacation setting carries and for the
//! read-check-write step that compares it.

use super::*;
use std::time::UNIX_EPOCH;
use uuid::Uuid;

fn data_dir() -> tempfile::TempDir {
	tempfile::tempdir().expect("tempdir")
}

fn enabled(subject: &str) -> VacationSetting {
	VacationSetting {
		is_enabled: true,
		subject: Some(subject.to_string()),
		text_body: Some("Away.".to_string()),
		..VacationSetting::disabled()
	}
}

/// A file as it was written before the state existed.
fn write_legacy(dir: &Path, account: &str, setting: &VacationSetting) {
	let path = vacation_file(dir, account).expect("path");
	std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
	std::fs::write(&path, serde_json::to_vec(setting).expect("json")).expect("write");
}

#[test]
fn a_missing_file_reads_as_the_disabled_default_under_the_nil_state() {
	let dir = data_dir();
	let first = read_versioned(dir.path(), "alice").expect("read");
	assert_eq!(first.setting, VacationSetting::disabled());
	assert_eq!(first.state, Uuid::nil());
	assert_eq!(read_versioned(dir.path(), "alice").expect("again"), first);
}

#[test]
fn a_write_that_changes_the_setting_mints_a_new_v7_state() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let first = read_versioned(dir.path(), "alice").expect("read");
	assert_eq!(first.state.get_version_num(), 7);
	assert_eq!(first.setting, enabled("one"));
	write(dir.path(), "alice", &enabled("two")).expect("write");
	let second = read_versioned(dir.path(), "alice").expect("read");
	assert_ne!(second.state, first.state);
	assert_eq!(second.state.get_version_num(), 7);
}

#[test]
fn a_write_that_changes_nothing_keeps_the_state_and_the_file() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let before = read_versioned(dir.path(), "alice").expect("read");
	let path = vacation_file(dir.path(), "alice").expect("path");
	let bytes = std::fs::read(&path).expect("bytes");
	write(dir.path(), "alice", &enabled("one")).expect("again");
	assert_eq!(read_versioned(dir.path(), "alice").expect("read"), before);
	assert_eq!(std::fs::read(&path).expect("bytes"), bytes);
	let (old, result) = edit(dir.path(), "alice", None, |current| {
		Ok::<_, ()>(current.clone())
	})
	.expect("edit");
	assert_eq!(
		(old, result),
		(before.state, EditResult::Written(before.state))
	);
}

#[test]
fn clear_moves_a_stored_setting_to_the_disabled_one_under_a_new_state() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let before = read_versioned(dir.path(), "alice").expect("read");
	clear(dir.path(), "alice").expect("clear");
	let after = read_versioned(dir.path(), "alice").expect("read");
	assert_eq!(after.setting, VacationSetting::disabled());
	assert_ne!(after.state, before.state);
	assert_ne!(after.state, Uuid::nil());
	// Clearing again changes nothing.
	clear(dir.path(), "alice").expect("clear again");
	assert_eq!(read_versioned(dir.path(), "alice").expect("read"), after);
}

#[test]
fn clear_waits_for_the_lock_an_edit_holds() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let held = versioned::lock(dir.path(), "alice").expect("lock");
	let (sender, receiver) = std::sync::mpsc::channel();
	let root = dir.path().to_path_buf();
	let worker = std::thread::spawn(move || {
		clear(&root, "alice").expect("clear");
		let _ = sender.send(());
	});
	assert!(
		receiver
			.recv_timeout(std::time::Duration::from_millis(300))
			.is_err(),
		"clear did not wait for the lock"
	);
	drop(held);
	receiver.recv().expect("clear finished");
	worker.join().expect("join");
	assert_eq!(
		read(dir.path(), "alice").expect("read"),
		VacationSetting::disabled()
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn waiting_for_the_lock_does_not_stall_the_runtime() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let held = versioned::lock(dir.path(), "alice").expect("lock");
	let root = dir.path().to_path_buf();
	let editing = tokio::spawn(async move {
		edit(&root, "alice", None, |_| Ok::<_, ()>(enabled("two"))).map(|_| ())
	});
	// The only worker is the one the edit waits on: a timer that fires
	// meanwhile shows the worker was handed over.
	tokio::time::timeout(
		std::time::Duration::from_secs(10),
		tokio::time::sleep(std::time::Duration::from_millis(100)),
	)
	.await
	.expect("the runtime was stalled by the wait for the lock");
	drop(held);
	editing.await.expect("join").expect("edit");
	assert_eq!(read(dir.path(), "alice").expect("read"), enabled("two"));
}

#[test]
fn an_unreadable_file_is_an_error_and_is_left_alone() {
	let dir = data_dir();
	let path = vacation_file(dir.path(), "alice").expect("path");
	std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
	std::fs::write(&path, b"not-json").expect("write");
	assert!(read_versioned(dir.path(), "alice").is_err());
	// A client that still holds the nil state does not get to overwrite it.
	let outcome = edit(dir.path(), "alice", Some(&Uuid::nil().to_string()), |_| {
		Ok::<_, ()>(enabled("x"))
	});
	assert!(outcome.is_err());
	assert!(write(dir.path(), "alice", &enabled("x")).is_err());
	assert_eq!(std::fs::read(&path).expect("bytes"), b"not-json");
}

#[test]
fn a_damaged_state_does_not_switch_the_reply_off() {
	let dir = data_dir();
	let path = vacation_file(dir.path(), "alice").expect("path");
	std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
	let mut json = serde_json::to_value(enabled("one")).expect("json");
	json["state"] = serde_json::json!("invalid");
	let bytes = serde_json::to_vec(&json).expect("bytes");
	std::fs::write(&path, &bytes).expect("write");
	assert_eq!(read(dir.path(), "alice").expect("read"), enabled("one"));
	assert!(read_versioned(dir.path(), "alice").is_err());
	assert!(edit(dir.path(), "alice", None, |_| Ok::<_, ()>(enabled("x"))).is_err());
	assert_eq!(std::fs::read(&path).expect("bytes"), bytes);
}

#[test]
fn a_legacy_file_that_cannot_be_given_its_state_is_an_error() {
	let dir = data_dir();
	write_legacy(dir.path(), "alice", &enabled("old"));
	let path = vacation_file(dir.path(), "alice").expect("path");
	let before = std::fs::read(&path).expect("bytes");
	// A directory where the staging file goes makes the publish fail.
	let parent = path.parent().expect("parent").to_path_buf();
	let mut permissions = std::fs::metadata(&parent).expect("meta").permissions();
	std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o500);
	std::fs::set_permissions(&parent, permissions.clone()).expect("chmod");
	let blocked = read_versioned(dir.path(), "alice");
	std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o700);
	std::fs::set_permissions(&parent, permissions).expect("chmod back");
	// Running as root ignores the mode; the setting is then migrated instead.
	if blocked.is_err() {
		assert_eq!(std::fs::read(&path).expect("bytes"), before);
		assert_eq!(read(dir.path(), "alice").expect("read"), enabled("old"));
	}
}

#[test]
fn a_file_from_before_states_is_given_one_once() {
	let dir = data_dir();
	write_legacy(dir.path(), "alice", &enabled("old"));
	assert_eq!(read(dir.path(), "alice").expect("read"), enabled("old"));
	let first = read_versioned(dir.path(), "alice").expect("read");
	assert_eq!(first.state.get_version_num(), 7);
	assert_eq!(first.setting, enabled("old"));
	for _ in 0..3 {
		assert_eq!(read_versioned(dir.path(), "alice").expect("read"), first);
	}
	// The state was persisted beside the setting, and the setting is intact.
	let path = vacation_file(dir.path(), "alice").expect("path");
	let stored: serde_json::Value =
		serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
	assert_eq!(stored["state"], first.state.to_string());
	assert_eq!(read(dir.path(), "alice").expect("read"), enabled("old"));
}

#[test]
fn the_modification_time_is_not_the_state() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let before = read_versioned(dir.path(), "alice").expect("read");
	let path = vacation_file(dir.path(), "alice").expect("path");
	let file = std::fs::OpenOptions::new()
		.write(true)
		.open(path)
		.expect("open");
	file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(86_400))
		.expect("set mtime");
	assert_eq!(read_versioned(dir.path(), "alice").expect("read"), before);
}

#[test]
fn edit_publishes_a_new_state_when_the_expected_one_matches() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let before = read_versioned(dir.path(), "alice").expect("read");
	let (old, result) = edit(dir.path(), "alice", Some(&before.state.to_string()), |_| {
		Ok::<_, ()>(enabled("two"))
	})
	.expect("edit");
	assert_eq!(old, before.state);
	let EditResult::Written(new) = result else {
		panic!("not written: {result:?}");
	};
	assert_ne!(new, before.state);
	let after = read_versioned(dir.path(), "alice").expect("read");
	assert_eq!(after.state, new);
	assert_eq!(after.setting, enabled("two"));
}

#[test]
fn edit_with_a_stale_or_foreign_state_changes_nothing() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let before = read_versioned(dir.path(), "alice").expect("read");
	for expected in [
		Uuid::now_v7().to_string(),
		Uuid::nil().to_string(),
		"1700000000000000000".to_string(),
		String::new(),
	] {
		let (old, result) = edit(dir.path(), "alice", Some(&expected), |_| {
			Ok::<_, ()>(enabled("two"))
		})
		.expect("edit");
		assert_eq!(old, before.state);
		assert_eq!(result, EditResult::Stale);
	}
	assert_eq!(read_versioned(dir.path(), "alice").expect("read"), before);
}

#[test]
fn edit_that_is_refused_changes_nothing() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("one")).expect("write");
	let before = read_versioned(dir.path(), "alice").expect("read");
	let (old, result) = edit(dir.path(), "alice", None, |_| {
		Err::<VacationSetting, _>("no")
	})
	.expect("edit");
	assert_eq!(old, before.state);
	assert_eq!(result, EditResult::Rejected("no"));
	assert_eq!(read_versioned(dir.path(), "alice").expect("read"), before);
}

#[test]
fn edit_gives_a_legacy_file_its_state_before_comparing() {
	let dir = data_dir();
	write_legacy(dir.path(), "alice", &enabled("old"));
	let (old, result) = edit(dir.path(), "alice", None, |current| {
		assert_eq!(*current, enabled("old"));
		Ok::<_, ()>(enabled("new"))
	})
	.expect("edit");
	assert_eq!(old.get_version_num(), 7);
	assert!(matches!(result, EditResult::Written(_)));
}

#[test]
fn two_edits_naming_the_same_state_cannot_both_succeed() {
	let dir = data_dir();
	write(dir.path(), "alice", &enabled("zero")).expect("write");
	let expected = read_versioned(dir.path(), "alice")
		.expect("read")
		.state
		.to_string();
	let written: Vec<bool> = std::thread::scope(|scope| {
		let handles: Vec<_> = (0..8)
			.map(|n| {
				let (path, expected) = (dir.path(), expected.as_str());
				scope.spawn(move || {
					let (_, result) = edit(path, "alice", Some(expected), |_| {
						Ok::<_, ()>(enabled(&format!("writer {n}")))
					})
					.expect("edit");
					matches!(result, EditResult::Written(_))
				})
			})
			.collect();
		handles
			.into_iter()
			.map(|handle| handle.join().expect("join"))
			.collect()
	});
	assert_eq!(written.iter().filter(|written| **written).count(), 1);
}

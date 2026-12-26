//! A flags sidecar is synced before its name moves, so a failed sync keeps the
//! flags that were there. A sidecar that holds no flags is read as none, and
//! is reported once.

use super::super::{
	FAIL_SYNC, REPORTED, REPORTED_MAX, first_report, read_flags, remove_stale_staged, write_flags,
};
use crate::imap::mailbox::Flag;
use crate::util::path_component::{MessageExt, message_file, message_tmp_file};
use std::time::{Duration, UNIX_EPOCH};
use uuid::Uuid;

#[test]
fn a_sidecar_whose_content_cannot_be_synced_keeps_the_old_flags() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	write_flags(dir.path(), id, &[Flag::Seen]).expect("first write");
	FAIL_SYNC.with(|refuse| refuse.set(true));
	let result = write_flags(dir.path(), id, &[Flag::Flagged]);
	FAIL_SYNC.with(|refuse| refuse.set(false));
	assert!(
		result.is_err(),
		"a sidecar that was not synced is not reported as written"
	);
	assert_eq!(read_flags(dir.path(), dir.path(), id), vec![Flag::Seen]);
}

#[test]
fn an_empty_sidecar_reads_as_no_flags_and_is_reported_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	std::fs::write(
		message_file(dir.path(), id, MessageExt::Flags).expect("sidecar"),
		b"",
	)
	.expect("empty sidecar");
	assert_eq!(read_flags(dir.path(), dir.path(), id), Vec::<Flag>::new());
	assert!(
		!first_report(id),
		"the read above already reported the sidecar"
	);
}

#[test]
fn a_message_whose_sidecar_is_unreadable_is_reported_once() {
	let id = Uuid::now_v7();
	assert!(first_report(id), "the first report is logged");
	assert!(
		!first_report(id),
		"a second report of the same message is not"
	);
}

#[test]
fn a_staged_sidecar_an_hour_old_is_removed_and_a_recent_one_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let old = message_tmp_file(dir.path(), id, MessageExt::Flags).expect("old name");
	let recent = message_tmp_file(dir.path(), id, MessageExt::Flags).expect("recent name");
	std::fs::write(&old, b"[]").expect("old staging");
	std::fs::write(&recent, b"[]").expect("recent staging");
	std::fs::File::options()
		.write(true)
		.open(&old)
		.expect("open")
		.set_modified(UNIX_EPOCH + Duration::from_secs(1))
		.expect("age");
	remove_stale_staged(dir.path(), dir.path());
	assert!(!old.exists(), "a staged sidecar an hour old is removed");
	assert!(recent.exists(), "a staged sidecar just written is kept");
}

#[test]
fn the_remembered_unreadable_sidecars_are_bounded() {
	for _ in 0..(REPORTED_MAX + 100) {
		first_report(Uuid::now_v7());
	}
	let remembered = REPORTED
		.lock()
		.unwrap_or_else(|poisoned| poisoned.into_inner())
		.len();
	assert!(
		remembered <= REPORTED_MAX,
		"{remembered} messages remembered, at most {REPORTED_MAX} are kept"
	);
}

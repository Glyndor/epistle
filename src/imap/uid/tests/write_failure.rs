//! A UID whose sidecar or counter cannot be written is not handed out: the
//! write error goes up, and the next scan assigns from what is on disk.

use super::super::resolve_uids;
use crate::util::path_component::{MessageExt, StateFile, message_file, state_file};
use uuid::Uuid;

fn mailbox(count: usize) -> (tempfile::TempDir, Vec<Uuid>) {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut ids: Vec<Uuid> = (0..count).map(|_| Uuid::now_v7()).collect();
	ids.sort();
	for id in &ids {
		std::fs::write(
			dir.path().join(format!("{id}.eml")),
			b"Subject: s\r\n\r\nb\r\n",
		)
		.expect("message");
	}
	(dir, ids)
}

/// A directory at `path` makes the rename of a staged file onto that name
/// fail, as a name the disk refuses to write would.
fn block(path: &std::path::Path) {
	std::fs::create_dir(path).expect("block the name");
}

#[test]
fn a_sidecar_write_that_fails_twice_is_reported_and_its_uid_is_not_announced() {
	let (dir, ids) = mailbox(2);
	let blocked = message_file(dir.path(), ids[1], MessageExt::Uid).expect("sidecar");
	block(&blocked);
	assert!(
		resolve_uids(dir.path(), dir.path(), &ids).is_err(),
		"the first failed write is reported"
	);
	assert!(
		resolve_uids(dir.path(), dir.path(), &ids).is_err(),
		"the second failed write is reported"
	);
	std::fs::remove_dir(&blocked).expect("unblock");
	assert_eq!(
		resolve_uids(dir.path(), dir.path(), &ids).expect("uids"),
		vec![1, 2],
		"the write that works hands out the next UID, once"
	);
}

#[test]
fn a_counter_write_that_fails_is_reported_and_the_recorded_uids_are_kept() {
	let (dir, ids) = mailbox(2);
	let counter = state_file(dir.path(), StateFile::UidNext).expect("counter");
	block(&counter);
	assert!(
		resolve_uids(dir.path(), dir.path(), &ids).is_err(),
		"a failed counter write is reported"
	);
	std::fs::remove_dir(&counter).expect("unblock");
	assert_eq!(
		resolve_uids(dir.path(), dir.path(), &ids).expect("uids"),
		vec![1, 2],
		"the UIDs the sidecars hold are read back, not assigned again"
	);
}

#[cfg(target_os = "linux")]
#[test]
fn assigning_a_thousand_uids_makes_a_fixed_number_of_syncs() {
	// The sidecars are written without a sync each and synced once, so the
	// syncs do not grow with the messages.
	let (dir, ids) = mailbox(1000);
	let before = crate::util::fs_walk::rooted_write::sync_calls();
	let uids = resolve_uids(dir.path(), dir.path(), &ids).expect("uids");
	let syncs = crate::util::fs_walk::rooted_write::sync_calls() - before;
	assert_eq!(uids.len(), 1000);
	assert!(
		syncs <= 4,
		"{syncs} syncs for 1,000 UIDs; a sync per sidecar would make 2,000"
	);
}

//! A batch of staged sidecars that fails part way keeps the sidecars it
//! already moved, and leaves no staging name behind.

use super::super::{commit_staged, stage_flags};
use crate::imap::mailbox::Flag;
use crate::util::path_component::{MessageExt, message_file};
use uuid::Uuid;

#[test]
fn a_rename_that_fails_part_way_keeps_the_moved_sidecars_and_no_staging_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	let ids = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
	let staged: Vec<_> = ids
		.iter()
		.map(|id| stage_flags(root, *id, &[Flag::Seen]).expect("stage"))
		.collect();
	// The target of the second sidecar is a directory, so its rename fails.
	let blocked = message_file(root, ids[1], MessageExt::Flags).expect("path");
	std::fs::create_dir(&blocked).expect("directory");
	assert!(commit_staged(root, root, &staged).is_err());
	let first = message_file(root, ids[0], MessageExt::Flags).expect("path");
	assert!(first.is_file(), "the first sidecar stays renamed");
	let leftovers: Vec<String> = std::fs::read_dir(root)
		.expect("read dir")
		.filter_map(|entry| entry.ok()?.file_name().into_string().ok())
		.filter(|name| name.ends_with(".tmp"))
		.collect();
	assert!(
		leftovers.is_empty(),
		"no staging name is left: {leftovers:?}"
	);
}

//! A restore syncs each file before it renames it into place, so a power loss
//! after the restore reports success cannot leave an empty file behind.

use super::DURABILITY;
use super::lay_files;

#[test]
fn a_restored_file_is_synced_before_it_is_renamed_into_place() {
	let data = tempfile::tempdir().expect("tempdir");
	let entries = vec![("data/notes/one.eml".to_string(), 0o600, b"body".to_vec())];
	DURABILITY.with(|log| log.borrow_mut().clear());
	lay_files(&entries, data.path()).expect("lay");
	let log = DURABILITY.with(|log| log.borrow().clone());
	let synced = log.iter().position(|event| event == "sync notes/one.eml");
	let renamed = log.iter().position(|event| event == "rename notes/one.eml");
	assert!(
		matches!((synced, renamed), (Some(s), Some(r)) if s < r),
		"each file is synced before its rename: {log:?}"
	);
}

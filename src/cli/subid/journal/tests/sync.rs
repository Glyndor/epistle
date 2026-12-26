//! Tests for the sync of the directory a journal is created in.

use super::super::store;

/// A journal directory that does not exist yet is created by the first write,
/// and the directory that holds it is synced before the journal is written.
#[test]
fn the_parent_of_a_new_journal_directory_is_synced() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("epistle-subid");
	let text = "subuid 100000 165536 65536\n";
	store::SYNCED_PARENTS.with(|log| log.borrow_mut().clear());
	store::write(&dir, Some(text)).expect("write");
	let synced = store::SYNCED_PARENTS.with(|log| log.borrow().clone());
	assert_eq!(synced, vec![root.path().to_path_buf()]);
	assert_eq!(store::read(&dir).expect("read").as_deref(), Some(text));
}

/// A write to a directory that already exists syncs its parent too, so a
/// first write whose sync failed is followed by a sync on the next write.
#[test]
fn a_later_write_syncs_the_parent_again() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("epistle-subid");
	let text = "subuid 100000 165536 65536\n";
	store::SYNCED_PARENTS.with(|log| log.borrow_mut().clear());
	store::write(&dir, Some(text)).expect("first write");
	store::write(&dir, Some(text)).expect("second write");
	let synced = store::SYNCED_PARENTS.with(|log| log.borrow().clone());
	assert_eq!(
		synced,
		vec![root.path().to_path_buf(), root.path().to_path_buf()]
	);
}

//! A folder an older release kept under the digest of a name, found next to
//! the folder of the identifier, is added to it and nothing is lost.

use std::path::Path;

use super::ids::{ACME, NOW, OTHER, TARGET, id_of, orphans, start};
use super::*;

/// Write a marker for `address` with `text` in `folder`.
fn put(folder: &Path, address: &str, text: &str) {
	std::fs::create_dir_all(folder).expect("folder");
	std::fs::write(folder.join(digest_name(address)), text).expect("marker");
}

fn manual(address: &str) -> String {
	format!("{address}\n{NOW}\t550 gone\n")
}

fn automatic(address: &str, until: u64) -> String {
	format!("{address}\n{NOW}\t550 gone\nauto\t{until}\n")
}

/// The list, the folder of the old release and the one of the identifier.
fn both(dir: &Path) -> (SuppressionList, Rules, PathBuf, PathBuf) {
	let list = SuppressionList::open(dir).expect("open");
	let rules = start(dir, ACME);
	let tenants = list.dir.join("tenants");
	let old = tenants.join(digest_name("acme"));
	let new = tenants.join(id_of(dir, "acme"));
	(list, rules, old, new)
}

#[test]
fn the_entries_of_both_folders_are_kept_and_the_old_folder_goes_to_orphans() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, rules, old, new) = both(dir.path());
	put(&old, TARGET, &manual(TARGET));
	put(&new, OTHER, &manual(OTHER));
	list.publish_tenants(&rules).expect("publish");
	assert_eq!(list.list_for_tenant("acme"), [TARGET, OTHER]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(list.is_blocked("bob@a.example", OTHER, NOW));
	assert!(!old.exists(), "the old folder was retired");
	assert!(orphans(&list).join(digest_name("acme")).is_dir());
}

#[test]
fn an_empty_folder_of_the_identifier_receives_the_old_entries() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, rules, old, new) = both(dir.path());
	put(&old, TARGET, &manual(TARGET));
	std::fs::create_dir_all(&new).expect("new folder");
	list.publish_tenants(&rules).expect("publish");
	assert_eq!(list.list_for_tenant("acme"), [TARGET]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
}

#[test]
fn an_address_in_both_keeps_the_entry_that_blocks_longer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, rules, old, new) = both(dir.path());
	// By hand in the old folder, automatic in the new one: the hand-made
	// entry never ends and wins.
	put(&old, TARGET, &manual(TARGET));
	put(&new, TARGET, &automatic(TARGET, NOW + 10));
	// The new folder holds the longer automatic entry, the old the shorter.
	put(&old, OTHER, &automatic(OTHER, NOW + 10));
	put(&new, OTHER, &automatic(OTHER, NOW + 1000));
	list.publish_tenants(&rules).expect("publish");
	let entries = list.entries_for_tenant("acme");
	let target = entries
		.iter()
		.find(|e| e.address == TARGET)
		.expect("target");
	assert!(!target.automatic, "the entry added by hand stays");
	assert_eq!(target.until, None);
	let other = entries.iter().find(|e| e.address == OTHER).expect("other");
	assert_eq!(other.until, Some(NOW + 1000));
}

#[test]
fn a_marker_that_holds_no_entry_does_not_stop_the_publication() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, rules, old, new) = both(dir.path());
	put(&old, TARGET, &manual(TARGET));
	std::fs::write(old.join(digest_name(OTHER)), "").expect("broken marker");
	std::fs::create_dir_all(&new).expect("new folder");
	list.publish_tenants(&rules)
		.expect("a broken marker does not stop it");
	assert_eq!(list.list_for_tenant("acme"), [TARGET]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(!old.exists(), "the old folder was retired");
	let kept = orphans(&list).join(digest_name("acme"));
	assert!(
		kept.join(digest_name(OTHER)).is_file(),
		"the broken marker stays in orphans for the operator"
	);
	assert!(kept.join(digest_name(TARGET)).is_file());
	assert!(list.dir.join("tenants").join("map").is_file());
	assert!(
		list.try_is_blocked("bob@a.example", OTHER, NOW).is_err(),
		"the address of the broken marker is still refused, not let through"
	);
}

#[test]
fn a_marker_that_is_not_text_does_not_stop_the_publication() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, rules, old, new) = both(dir.path());
	put(&old, TARGET, &manual(TARGET));
	std::fs::write(old.join(digest_name(OTHER)), b"\xff\xfe\x00").expect("broken marker");
	std::fs::create_dir_all(&new).expect("new folder");
	list.publish_tenants(&rules).expect("publish");
	assert_eq!(list.list_for_tenant("acme"), [TARGET]);
	assert!(
		list.try_is_blocked("bob@a.example", OTHER, NOW).is_err(),
		"the address of the marker that is not text is still refused"
	);
	assert!(
		orphans(&list)
			.join(digest_name("acme"))
			.join(digest_name(OTHER))
			.is_file()
	);
}

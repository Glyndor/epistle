//! Tests for the alias disabled-overlay store.

use super::*;
use crate::directory_store::AccountStore;

fn store(dir: &std::path::Path) -> AliasStore {
	AliasStore::open(dir).expect("open")
}

#[test]
fn open_missing_file_yields_empty_overlay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	assert!(!store.is_disabled("team@example.org"));
	assert_eq!(store.disabled_addresses().count(), 0);
}

#[test]
fn set_enabled_disables_then_re_enables() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = store(dir.path());
	assert!(!store.is_disabled("team@example.org"));

	let was = store
		.set_enabled("team@example.org", false)
		.expect("disable");
	assert!(!was);
	assert!(store.is_disabled("team@example.org"));

	let was = store.set_enabled("team@example.org", true).expect("enable");
	assert!(was);
	assert!(!store.is_disabled("team@example.org"));
}

#[test]
fn lookup_is_case_insensitive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = store(dir.path());
	store
		.set_enabled("Team@Example.org", false)
		.expect("disable");
	assert!(store.is_disabled("team@example.org"));
	assert!(store.is_disabled("TEAM@EXAMPLE.ORG"));
}

#[test]
fn set_enabled_is_idempotent_and_does_not_rewrite_unnecessarily() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = store(dir.path());
	// Enabling an already-enabled alias is a no-op: no file is written.
	let before = std::fs::read_to_string(dir.path().join("aliases.json")).ok();
	store.set_enabled("team@example.org", true).expect("enable");
	let after = std::fs::read_to_string(dir.path().join("aliases.json")).ok();
	assert_eq!(before, after);

	// Disabling twice in a row also stays idempotent — same flag, no write.
	store
		.set_enabled("team@example.org", false)
		.expect("disable");
	let written = std::fs::read_to_string(dir.path().join("aliases.json")).expect("file");
	store
		.set_enabled("team@example.org", false)
		.expect("disable again");
	let again = std::fs::read_to_string(dir.path().join("aliases.json")).expect("file");
	assert_eq!(written, again);
}

#[test]
fn state_persists_across_restart() {
	let dir = tempfile::tempdir().expect("tempdir");
	{
		let mut store = store(dir.path());
		store
			.set_enabled("team@example.org", false)
			.expect("disable");
		store
			.set_enabled("sales@example.org", false)
			.expect("disable");
	}
	let reopened = store(dir.path());
	assert!(reopened.is_disabled("team@example.org"));
	assert!(reopened.is_disabled("sales@example.org"));
	assert!(!reopened.is_disabled("info@example.org"));
	assert_eq!(reopened.disabled_addresses().count(), 2);
}

#[test]
fn disabled_file_is_sorted_for_stable_diffs() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = store(dir.path());
	store.set_enabled("zeta@example.org", false).expect("z");
	store.set_enabled("alpha@example.org", false).expect("a");
	store.set_enabled("mu@example.org", false).expect("m");
	let text = std::fs::read_to_string(dir.path().join("aliases.json")).expect("file");
	let positions: Vec<_> = ["alpha", "mu", "zeta"]
		.into_iter()
		.map(|needle| text.find(needle).expect("present"))
		.collect();
	assert!(
		positions.windows(2).all(|w| w[0] < w[1]),
		"addresses are not sorted: {positions:?}"
	);
}

#[test]
fn unknown_alias_is_not_disabled() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	assert!(!store.is_disabled("never-touched@example.org"));
}

fn alias(address: &str) -> crate::config::Alias {
	crate::config::Alias {
		rules: Default::default(),
		address: address.to_string(),
		members: vec!["alice@example.org".to_string()],
		senders: Vec::new(),
		hidden: true,
		list_id: None,
	}
}

fn account_store(dir: &std::path::Path) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open account store")
	.with_aliases(vec![alias("team@example.org"), alias("sales@example.org")])
}

fn set_dir_mode(dir: &std::path::Path, mode: u32) {
	use std::os::unix::fs::PermissionsExt as _;
	std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

#[test]
fn two_alias_stores_keep_both_disables() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut first = store(dir.path());
	let mut second = store(dir.path());
	first
		.set_enabled("team@example.org", false)
		.expect("first disables team");
	second
		.set_enabled("sales@example.org", false)
		.expect("second disables sales");
	let reopened = store(dir.path());
	assert!(reopened.is_disabled("team@example.org"));
	assert!(reopened.is_disabled("sales@example.org"));
}

#[test]
fn second_handle_enables_alias_only_the_first_disabled() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut first = store(dir.path());
	let mut second = store(dir.path());
	first
		.set_enabled("team@example.org", false)
		.expect("first disables team");
	let was = second
		.set_enabled("team@example.org", true)
		.expect("second enables team");
	assert!(was, "second handle must see the disable made by the first");
	assert!(!store(dir.path()).is_disabled("team@example.org"));
}

#[test]
fn account_store_handles_keep_both_disables() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = account_store(dir.path());
	let second = account_store(dir.path());
	first
		.set_alias_enabled("team@example.org", false)
		.expect("first disables team");
	second
		.set_alias_enabled("sales@example.org", false)
		.expect("second disables sales");
	let reopened = account_store(dir.path());
	assert!(reopened.alias_is_disabled("team@example.org"));
	assert!(reopened.alias_is_disabled("sales@example.org"));
}

#[test]
fn account_store_second_handle_enables_alias_first_disabled() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = account_store(dir.path());
	let second = account_store(dir.path());
	first
		.set_alias_enabled("team@example.org", false)
		.expect("first disables team");
	let was = second
		.set_alias_enabled("team@example.org", true)
		.expect("second enables team");
	assert!(
		was,
		"second handle must report the disable made by the first"
	);
	assert!(!account_store(dir.path()).alias_is_disabled("team@example.org"));
}

/// The directory path length of the store in the failed-write test. The
/// atomic write names its temporary file `.aliases.json.<uuid>.tmp` in the
/// same directory, 55 bytes past this path, so the kernel refuses that name
/// with `ENAMETOOLONG` for every uid. The overlay file itself, 13 bytes past
/// this path, and its lock file, 19 bytes past it, are still short enough.
const DEEP_STORE_DIR_LEN: usize = libc::PATH_MAX as usize - 36;

/// A directory under `base` whose path is exactly `len` bytes long, built
/// from components the kernel accepts (each under 255 bytes).
fn deep_dir(base: &std::path::Path, len: usize) -> std::path::PathBuf {
	let mut path = base.to_path_buf();
	// A full component adds 201 bytes: its 200 characters and the separator.
	while len - path.as_os_str().len() > 202 {
		path.push("d".repeat(200));
		std::fs::create_dir(&path).expect("nested directory");
	}
	path.push("e".repeat(len - path.as_os_str().len() - 1));
	std::fs::create_dir(&path).expect("final directory");
	assert_eq!(path.as_os_str().len(), len);
	path
}

#[test]
fn failed_write_leaves_memory_unchanged() {
	// Root ignores directory mode bits, so the failure is made by the path
	// instead: the write cannot name its temporary file, while the overlay
	// file can still be read. Both uids get the same error from the kernel.
	let dir = tempfile::tempdir().expect("tempdir");
	store(dir.path())
		.set_enabled("team@example.org", false)
		.expect("disable team");
	let deep = deep_dir(dir.path(), DEEP_STORE_DIR_LEN);
	std::fs::rename(dir.path().join("aliases.json"), deep.join("aliases.json"))
		.expect("move the overlay file");
	let mut store = store(&deep);
	let result = store.set_enabled("sales@example.org", false);
	assert!(
		matches!(
			&result,
			Err(StoreError::Io(error)) if error.raw_os_error() == Some(libc::ENAMETOOLONG)
		),
		"the write must fail with ENAMETOOLONG, got {result:?}"
	);
	assert!(!store.is_disabled("sales@example.org"));
	assert!(store.is_disabled("team@example.org"));
}

#[test]
fn repeating_the_same_value_does_not_rewrite_the_file() {
	use std::os::unix::fs::MetadataExt as _;
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = store(dir.path());
	store
		.set_enabled("team@example.org", false)
		.expect("disable team");
	// A rewrite renames a new file into place, so it has a new inode. Root
	// ignores the read-only mode, so the inode is what shows no write happened.
	let file = dir.path().join("aliases.json");
	let inode = std::fs::metadata(&file).expect("file").ino();
	set_dir_mode(dir.path(), 0o500);
	let result = store.set_enabled("team@example.org", false);
	set_dir_mode(dir.path(), 0o700);
	assert!(result.expect("no write is needed"));
	assert_eq!(
		std::fs::metadata(&file).expect("file").ino(),
		inode,
		"the file was rewritten"
	);
}

#[test]
fn a_disabled_file_that_does_not_parse_refuses_the_write_and_keeps_the_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = store(dir.path());
	store
		.set_enabled("team@example.org", false)
		.expect("disable");
	std::fs::write(dir.path().join("aliases.json"), "{").expect("corrupt the file");
	assert!(matches!(
		store.set_enabled("sales@example.org", false),
		Err(StoreError::Invalid(_))
	));
	assert_eq!(
		std::fs::read_to_string(dir.path().join("aliases.json")).expect("file"),
		"{",
		"the file is left as it was"
	);
	assert!(store.is_disabled("team@example.org"));
	assert!(!store.is_disabled("sales@example.org"));
	assert_eq!(store.disabled_addresses().count(), 1);
}

#[test]
fn a_no_op_enable_from_an_older_handle_keeps_the_disable_of_another() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut first = store(dir.path());
	let mut second = store(dir.path());
	first
		.set_enabled("team@example.org", false)
		.expect("first disables team");
	// Enabling sales writes nothing, but the handle reads the file again.
	let was = second
		.set_enabled("sales@example.org", true)
		.expect("second enables sales");
	assert!(!was, "sales was never disabled");
	assert!(
		second.is_disabled("team@example.org"),
		"the older handle must see the disable made by the first"
	);
	assert!(!second.is_disabled("sales@example.org"));
}

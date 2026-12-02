//! `account-ids.toml`: what it holds, how it is written and read.

use std::os::unix::fs::PermissionsExt;

use crate::directory_store::AccountId;
use crate::directory_store::account_id::registry::{self, Registry, Source};

const NOW: &str = "2026-12-02T10:00:00Z";

#[test]
fn a_missing_file_is_an_empty_registry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let loaded = Registry::load(&registry::path(dir.path())).expect("load");
	assert!(loaded.accounts.is_empty() && loaded.tombstones.is_empty());
}

#[test]
fn entries_and_tombstones_survive_a_write() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = registry::path(dir.path());
	let (kept, gone) = (AccountId::new(), AccountId::new());
	let mut registry = Registry::default();
	registry.insert(kept, "bob", Source::Dynamic, NOW);
	registry.insert(gone, "carol", Source::Static, NOW);
	registry.retire(gone, "carol", NOW);
	registry.save(&path).expect("save");

	let text = std::fs::read_to_string(&path).expect("file");
	assert!(
		text.contains("[[account]]") && text.contains("[[tombstone]]"),
		"{text}"
	);
	assert!(text.contains("source = \"dynamic\""), "{text}");
	assert_eq!(
		std::fs::metadata(&path)
			.expect("metadata")
			.permissions()
			.mode()
			& 0o777,
		0o600
	);

	let loaded = Registry::load(&path).expect("load");
	assert_eq!(
		loaded.live(Source::Dynamic, "bob").map(|e| e.id),
		Some(kept)
	);
	assert!(loaded.live(Source::Static, "carol").is_none());
	assert!(loaded.is_tombstoned(gone) && !loaded.is_tombstoned(kept));
}

#[test]
fn a_write_leaves_only_the_file_and_a_leftover_staging_file_is_ignored() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = registry::path(dir.path());
	let id = AccountId::new();
	let mut registry = Registry::default();
	registry.insert(id, "bob", Source::Dynamic, NOW);
	registry.save(&path).expect("save");
	let names: Vec<String> = std::fs::read_dir(dir.path())
		.expect("list")
		.flatten()
		.map(|entry| entry.file_name().to_string_lossy().into_owned())
		.collect();
	assert_eq!(names, vec!["account-ids.toml".to_string()]);

	// A staging file a crash left behind, with half a write in it.
	let stray = dir
		.path()
		.join(format!(".account-ids.toml.{}.tmp", uuid::Uuid::now_v7()));
	std::fs::write(&stray, "[[account]]\nid = \"half").expect("stray");
	let loaded = Registry::load(&path).expect("load with a stray staging file");
	assert_eq!(loaded.live(Source::Dynamic, "bob").map(|e| e.id), Some(id));
}

#[test]
fn a_file_that_cannot_be_understood_is_an_error_not_an_empty_registry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = registry::path(dir.path());
	std::fs::write(&path, "[[account]]\nid = \"nope\"\n").expect("write");
	let error = Registry::load(&path).expect_err("must not read as empty");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
	// The message names the file and never quotes it: the file holds account
	// names, which must not reach a log.
	assert!(error.to_string().contains("account-ids.toml"), "{error}");
	assert!(!error.to_string().contains("nope"), "{error}");
}

#[test]
fn retiring_twice_keeps_one_tombstone_and_a_retired_entry_is_not_live() {
	let mut registry = Registry::default();
	let id = AccountId::new();
	registry.insert(id, "bob", Source::Dynamic, NOW);
	registry.retire(id, "bob", NOW);
	registry.retire(id, "bob", NOW);
	assert_eq!(registry.tombstones.len(), 1);
	assert!(registry.accounts.is_empty());
	// A listing that still names a retired identifier does not make it live.
	registry.insert(id, "bob", Source::Dynamic, NOW);
	assert!(registry.live(Source::Dynamic, "bob").is_none());
}

#[test]
fn a_copy_cannot_retire_the_identifier_of_another_account() {
	let mut registry = Registry::default();
	let alice = AccountId::new();
	registry.insert(alice, "alice", Source::Dynamic, NOW);
	registry.retire_owned(Source::Dynamic, "bob", alice, NOW);
	assert_eq!(
		registry.live(Source::Dynamic, "alice").map(|e| e.id),
		Some(alice)
	);
	assert!(!registry.is_tombstoned(alice));
	registry.retire_owned(Source::Dynamic, "alice", alice, NOW);
	assert!(registry.is_tombstoned(alice));
}

//! The line of a change names the account the write found.

use super::*;
use crate::storage::audit_log::{AuditLog, scoped};
use crate::test_support::accounts::{replace, store as store_with};

/// What a line of the log names after `change`, made through a store that was
/// opened before the account was removed and made again under its name.
fn named_after(change: impl FnOnce(&AccountStore) -> ExitCode) {
	let dir = tempfile::tempdir().expect("tempdir");
	let before = store_with(dir.path(), &["alice"]);
	let other = store_with(dir.path(), &[]);
	replace(dir.path(), &other, "alice");
	let _log = scoped(Some(AuditLog::new(dir.path())));
	assert_eq!(change(&before), ExitCode::SUCCESS);
	let written: String = std::fs::read_dir(dir.path().join("audit"))
		.expect("audit folder")
		.map(|file| std::fs::read_to_string(file.expect("entry").path()).expect("read"))
		.collect();
	let line: serde_json::Value = serde_json::from_str(written.trim()).expect("one line");
	let id = other.account_id("alice").expect("an identifier");
	assert_eq!(line["account"], crate::log_id::of(&id), "{line}");
}

#[test]
fn a_display_name_names_the_account_that_was_written() {
	named_after(|store| set_name_with_store(store, "alice", "Alice", &mut Vec::new(), false));
}

#[test]
fn a_password_names_the_account_that_was_written() {
	named_after(|store| {
		let typed = format!("{}\n", crate::test_support::fixtures::password());
		password_with_store(
			store,
			"alice",
			&mut typed.as_bytes(),
			&mut Vec::new(),
			false,
		)
	});
}

#[test]
fn protocols_name_the_account_that_was_written() {
	named_after(|store| protocols_with_store(store, "alice", None, &mut Vec::new(), false));
}

//! `epistle export` holds the recorded identifiers before it makes any output:
//! a link to a retired identifier's folder ends the command with no file.

use super::super::mailbox_data::export;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn config(data: &Path, dir: &Path) -> PathBuf {
	let path = dir.join("mail.toml");
	std::fs::write(
		&path,
		format!(
			"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n",
			data.display().to_string()
		),
	)
	.expect("write config");
	std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("chmod config");
	path
}

/// `alice` in the registry, with her recorded folder under `accounts/by-id`
/// holding one message, and the link `accounts/alice` to it. With `retired`,
/// the link leads to a folder of another, retired identifier instead.
fn linked_account(data: &Path, retired: bool) {
	std::fs::create_dir_all(data).expect("data");
	let accounts = crate::directory_store::AccountStore::open(
		data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open accounts");
	accounts
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..Default::default()
		})
		.expect("add alice");
	let recorded = accounts.accounts_with_ids()[0].1.to_string();
	drop(accounts);
	let link = data.join("accounts/alice");
	if link.is_symlink() {
		std::fs::remove_file(&link).expect("unlink the recorded one");
	}
	let id = if retired {
		uuid::Uuid::now_v7().to_string()
	} else {
		recorded
	};
	let folder = data.join("accounts/by-id").join(&id);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("name record");
	std::fs::write(folder.join("new/0001.eml"), b"Subject: hi\r\n\r\nbody\r\n").expect("mail");
	if retired {
		std::fs::write(folder.join(".retired"), "").expect("retired");
	}
	std::fs::write(data.join("accounts/by-id/.by-id"), "").expect("mark");
	std::os::unix::fs::symlink(Path::new("by-id").join(&id), &link).expect("link");
}

#[test]
fn a_link_to_a_retired_identifier_ends_the_export_before_any_file_is_made() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	linked_account(&data, true);
	let config = config(&data, dir.path());
	let out = dir.path().join("maildir");
	assert_eq!(
		export(&config, "alice".into(), Some(out.clone())),
		ExitCode::FAILURE
	);
	assert!(!out.exists(), "no output was made");
}

#[test]
fn a_link_to_a_live_identifier_exports_as_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	linked_account(&data, false);
	let config = config(&data, dir.path());
	let out = dir.path().join("maildir");
	assert_eq!(
		export(&config, "alice".into(), Some(out.clone())),
		ExitCode::SUCCESS
	);
	assert!(out.join("cur").is_dir(), "the maildir was written");
}

/// `alice` recorded under one identifier, and `accounts/alice` linked to the
/// folder of another identifier that holds one message and is not retired.
fn linked_to_another_holder(data: &Path) {
	let accounts = crate::directory_store::AccountStore::open(
		data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open accounts");
	accounts
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..Default::default()
		})
		.expect("add alice");
	let link = data.join("accounts/alice");
	if link.is_symlink() {
		std::fs::remove_file(&link).expect("unlink the recorded one");
	}
	let id = uuid::Uuid::now_v7().to_string();
	let folder = data.join("accounts/by-id").join(&id);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("name record");
	std::fs::write(folder.join("new/0001.eml"), b"Subject: hi\r\n\r\nbody\r\n").expect("mail");
	std::fs::write(data.join("accounts/by-id/.by-id"), "").expect("mark");
	std::os::unix::fs::symlink(Path::new("by-id").join(&id), &link).expect("link");
}

#[test]
fn a_link_to_another_holders_folder_ends_the_export_with_no_output() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(&data).expect("data");
	linked_to_another_holder(&data);
	let config = config(&data, dir.path());
	let out = dir.path().join("maildir");
	assert_eq!(
		export(&config, "alice".into(), Some(out.clone())),
		ExitCode::FAILURE
	);
	assert!(!out.exists(), "no output was made");
}

#[test]
fn a_plain_folder_of_the_old_layout_exports_as_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let folder = data.join("accounts/alice");
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(folder.join("new/0001.eml"), b"Subject: hi\r\n\r\nbody\r\n").expect("mail");
	let config = config(&data, dir.path());
	let out = dir.path().join("maildir");
	assert_eq!(
		export(&config, "alice".into(), Some(out.clone())),
		ExitCode::SUCCESS
	);
	assert!(out.join("cur").is_dir(), "the maildir was written");
}

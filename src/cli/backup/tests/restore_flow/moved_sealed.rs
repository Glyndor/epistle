//! Encrypted restores over account folders under `accounts/by-id`: the
//! same guarantees as the plain restores of `paths.rs` and `restore_guards.rs`,
//! with the archive sealed for a recipient and opened with its identity.

use super::super::*;
use crate::cli::backup::sealed::{Identity, Recipient, SealWriter, keygen};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const MOVED: &str = "018f2f4e-1111-7222-8333-444455556666";
const OTHER: &str = "018f2f4e-3333-7222-8333-444455556666";

type Entry = (String, u32, Vec<u8>);

fn entry(name: &str, body: &str) -> Entry {
	(name.to_string(), 0o600, body.as_bytes().to_vec())
}

/// An identity file and its recipient file (`<name>.pub`) in `dir`.
fn key_pair(dir: &Path) -> (PathBuf, PathBuf) {
	let identity = dir.join("key");
	let mut out = Vec::new();
	assert_eq!(keygen(&identity, false, &mut out), ExitCode::SUCCESS);
	(identity.clone(), dir.join("key.pub"))
}

/// `entries` as a tar.gz archive, sealed for the recipient in `recipient`.
fn sealed(entries: &[Entry], recipient: &Path) -> Vec<u8> {
	let archive = tar_gz(entries).expect("tar_gz");
	let recipient = Recipient::load(recipient).expect("recipient");
	let mut writer = SealWriter::new(Vec::new(), &recipient).expect("header");
	writer.write_all(&archive).expect("write");
	writer.finish().expect("finish")
}

fn config_at(data: &Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data.display()
	);
	toml::from_str(&toml).expect("config")
}

/// `data` with `alice` moved to the folder `id`, one message in it, and the
/// link `accounts/alice` that the server leaves behind.
fn moved_alice(data: &Path, id: &str) -> PathBuf {
	let folder = data.join("accounts/by-id").join(id);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(data.join("accounts/by-id/.by-id"), "").expect("mark");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("record");
	std::fs::write(folder.join("new/old.eml"), "old").expect("mail");
	symlink(format!("by-id/{id}"), data.join("accounts/alice")).expect("link");
	folder
}

/// Restore the sealed archive over `data`, with `identity`.
fn restore_sealed(
	data: &Path,
	archive: &[u8],
	identity: &Path,
	force: bool,
	dry_run: bool,
) -> (ExitCode, String) {
	let identity = Identity::load(identity).expect("identity");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let (exit, _) = run_restore_reporting_from(
		&config_at(data),
		&mut &archive[..],
		Some(&identity),
		force,
		dry_run,
		None,
		&mut out,
		&mut status,
	);
	(exit, String::from_utf8(status).expect("utf8"))
}

/// An encrypted archive that records `alice` under `by-id` is refused, before
/// anything is written, while `accounts/alice` is a live folder.
#[test]
fn an_encrypted_restore_refuses_a_folder_recorded_under_a_name_that_has_another() {
	let root = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = key_pair(root.path());
	let data = root.path().join("data");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("live alice");
	std::fs::write(data.join("accounts/alice/new/old.eml"), "old").expect("mail");
	let archive = sealed(
		&[
			entry("data/accounts/by-id/.by-id", ""),
			entry(
				&format!("data/accounts/by-id/{OTHER}/.account-name"),
				"alice\n",
			),
			entry(&format!("data/accounts/by-id/{OTHER}/new/m.eml"), "mail"),
		],
		&recipient,
	);
	for dry_run in [true, false] {
		let (exit, status) = restore_sealed(&data, &archive, &identity, false, dry_run);
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		assert!(!data.join("accounts/by-id").exists());
		assert_eq!(
			std::fs::read_to_string(data.join("accounts/alice/new/old.eml")).expect("mail"),
			"old"
		);
	}
}

/// An encrypted archive that names `accounts/alice`, restored over an alice
/// whose folder is under `by-id`, lays the mail under her name and keeps the
/// mail that was there.
#[test]
fn an_encrypted_restore_over_a_moved_account_lays_the_mail_under_its_name() {
	let root = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = key_pair(root.path());
	let data = root.path().join("data");
	moved_alice(&data, MOVED);
	let archive = sealed(
		&[entry(
			"data/accounts/alice/new/m1.eml",
			"Subject: hi\r\n\r\nbody",
		)],
		&recipient,
	);

	let (exit, status) = restore_sealed(&data, &archive, &identity, true, true);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	assert!(!data.join("accounts/alice/new/m1.eml").exists());

	let (exit, status) = restore_sealed(&data, &archive, &identity, true, false);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	assert!(!data.join("accounts/alice").is_symlink());
	assert!(data.join("accounts/alice/new/m1.eml").is_file());
	assert_eq!(
		std::fs::read_to_string(data.join("accounts/alice/new/old.eml")).expect("kept"),
		"old"
	);
	assert!(!data.join("accounts/by-id").exists());
}

/// An old-layout encrypted archive over a data directory whose
/// `account-ids.toml` cannot be read stops the restore, and the moved folder
/// stays where it was.
#[test]
fn an_encrypted_old_layout_restore_over_an_unreadable_registry_changes_no_folder() {
	let root = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = key_pair(root.path());
	let data = root.path().join("data");
	let folder = moved_alice(&data, MOVED);
	std::fs::write(data.join("account-ids.toml"), "this is [not = toml").expect("registry");
	let archive = sealed(
		&[entry(
			"data/accounts/alice/new/m.eml",
			"Subject: hi\r\n\r\nbody",
		)],
		&recipient,
	);

	let (exit, status) = restore_sealed(&data, &archive, &identity, true, false);
	assert_ne!(exit, ExitCode::SUCCESS, "{status}");
	assert!(!folder.join("new/m.eml").exists());
	let link = std::fs::read_link(data.join("accounts/alice")).expect("link");
	assert_eq!(link, Path::new("by-id").join(MOVED));
	assert_eq!(
		std::fs::read_to_string(folder.join(".account-name")).expect("record"),
		"alice\n"
	);
	assert_eq!(
		std::fs::read_to_string(folder.join("new/old.eml")).expect("mail"),
		"old"
	);
}

/// A real data directory where `alice` is an account: the identifier the
/// registry gives her, and the two registry files as text.
fn registry_with_alice(root: &Path) -> (String, String, String) {
	let source = root.join("source");
	std::fs::create_dir_all(source.join("accounts/by-id")).expect("source");
	std::fs::write(source.join("accounts/by-id/.by-id"), "").expect("mark");
	let store = crate::directory_store::AccountStore::open(
		&source,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	store
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add");
	let id = store.accounts_with_ids()[0].1.to_string();
	drop(store);
	let read = |name: &str| std::fs::read_to_string(source.join(name)).expect(name);
	(id, read("accounts.toml"), read("account-ids.toml"))
}

/// An encrypted archive that holds a folder under `by-id`, restored into an
/// empty data directory, links `accounts/alice` to that folder and reads the
/// mail through the account name.
#[test]
fn an_encrypted_restore_into_an_empty_data_dir_links_the_folder_under_its_name() {
	let root = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = key_pair(root.path());
	let data = root.path().join("data");
	std::fs::create_dir_all(&data).expect("empty data dir");
	let (id, accounts, ids) = registry_with_alice(root.path());
	let archive = sealed(
		&[
			entry("data/accounts/by-id/.by-id", ""),
			entry(
				&format!("data/accounts/by-id/{id}/.account-name"),
				"alice\n",
			),
			entry(
				&format!("data/accounts/by-id/{id}/new/m.eml"),
				"Subject: hi\r\n\r\nbody",
			),
			entry("data/account-ids.toml", &ids),
			entry("data/accounts.toml", &accounts),
		],
		&recipient,
	);

	let (exit, status) = restore_sealed(&data, &archive, &identity, false, false);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	let link = std::fs::read_link(data.join("accounts/alice")).expect("link");
	assert_eq!(link, Path::new("by-id").join(&id));
	assert_eq!(
		std::fs::read_to_string(data.join("accounts/alice/new/m.eml")).expect("mail"),
		"Subject: hi\r\n\r\nbody"
	);
}

/// The same registry, but the folder records `alice` under an identifier the
/// registry does not give her: no link is made to that folder and its mail
/// stays in it.
#[test]
fn an_encrypted_restore_does_not_link_a_folder_under_an_identifier_the_registry_does_not_give() {
	let root = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = key_pair(root.path());
	let data = root.path().join("data");
	std::fs::create_dir_all(&data).expect("empty data dir");
	let (_id, accounts, ids) = registry_with_alice(root.path());
	let archive = sealed(
		&[
			entry("data/accounts/by-id/.by-id", ""),
			entry(
				&format!("data/accounts/by-id/{OTHER}/.account-name"),
				"alice\n",
			),
			entry(
				&format!("data/accounts/by-id/{OTHER}/new/m.eml"),
				"Subject: hi\r\n\r\nbody",
			),
			entry("data/account-ids.toml", &ids),
			entry("data/accounts.toml", &accounts),
		],
		&recipient,
	);

	// The restore ends as a success and says nothing about the folder that
	// stays without a name: restore.rs relink_recorded only writes a note when
	// the linking fails.
	let (exit, status) = restore_sealed(&data, &archive, &identity, false, false);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	assert_eq!(std::fs::read_link(data.join("accounts/alice")).ok(), None);
	assert_eq!(
		std::fs::read_to_string(data.join(format!("accounts/by-id/{OTHER}/new/m.eml")))
			.expect("mail"),
		"Subject: hi\r\n\r\nbody"
	);
}

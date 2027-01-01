//! A backup of an installation whose account folders moved to
//! `accounts/by-id` restores with the registry held, and each account keeps
//! the identifier it had.

use super::super::*;
use crate::cli::backup::collect::collect_files;
use crate::directory_store::account_layout::adopt;
use crate::directory_store::{AccountStore, DynamicAccount};
use std::collections::HashMap;
use std::path::Path;

fn config_at(data: &Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data.display()
	);
	toml::from_str(&toml).expect("config")
}

fn open(data: &Path) -> AccountStore {
	AccountStore::open(
		data,
		vec!["example.org".to_string()],
		HashMap::new(),
		Vec::new(),
	)
	.expect("store")
}

fn id_of_alice(store: &AccountStore) -> crate::directory_store::AccountId {
	store
		.accounts_with_ids()
		.into_iter()
		.find(|(name, _)| name == "alice")
		.expect("alice")
		.1
}

#[test]
fn a_backup_of_moved_folders_restores_held_with_the_same_identifiers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical").join("data");
	std::fs::create_dir(&data).expect("data");
	let store = open(&data);
	store
		.add(DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add");
	let id = id_of_alice(&store);
	let inbox = data.join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("inbox");
	std::fs::write(inbox.join("m1.eml"), "m1").expect("mail");
	adopt(&data, &store.accounts_with_ids()).expect("adopt");
	drop(store);

	let entries = collect_files(&data).expect("files");
	let archive = tar_gz(&entries).expect("tar_gz");
	let restored = dir.path().join("restored").join("data");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&config_at(&restored),
		&archive,
		false,
		false,
		&mut out,
		&mut status,
	);
	let status = String::from_utf8(status).expect("utf8");
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");

	let text = std::fs::read_to_string(restored.join("account-ids.toml")).expect("registry");
	assert!(text.contains("[[holder]]"), "not held: {text}");
	assert!(!text.contains("[[account]]"), "old form: {text}");
	assert!(
		restored
			.join("accounts/by-id")
			.join(id.to_string())
			.is_dir()
	);

	let restored_store = open(&restored);
	assert_eq!(id_of_alice(&restored_store), id);
}

//! The account folders move only while this start has the store to itself, and
//! a start never keeps the store to itself for longer than that.

use super::super::super::store_lease::StoreLease;
use super::super::*;
use crate::storage::lock::FileLock;
use std::path::Path;

/// One account with a folder under its name, and one metrics listener.
fn with_one_folder(dir: &Path, port: u16) -> Config {
	let data = dir.join("data");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("inbox");
	std::fs::write(data.join("accounts/alice/new/1.eml"), "mail").expect("message");
	let hash =
		crate::smtp::auth::hash_password(crate::test_support::fixtures::password()).expect("hash");
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n\
		 [[accounts]]\nname = 'alice'\naddresses = ['alice@example.org']\npassword_hash = '{hash}'\n\
		 [[listeners]]\nkind = 'metrics'\naddr = '127.0.0.1'\nport = {port}\n",
		data.display(),
	))
	.expect("config")
}

async fn started(config: Config, port: u16) -> tokio::task::JoinHandle<std::io::Result<()>> {
	let mut server = tokio::spawn(super::super::super::serve(
		config,
		ServeRole::Mail,
		None,
		None,
	));
	super::answered(port, &mut server).await;
	server
}

fn is_link(path: &Path) -> bool {
	std::fs::symlink_metadata(path)
		.expect("account folder")
		.file_type()
		.is_symlink()
}

#[tokio::test]
async fn a_start_beside_another_holder_of_the_store_moves_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let port = crate::test_support::fixtures::free_port();
	let config = with_one_folder(dir.path(), port);
	let data = dir.path().join("data");
	let _other = FileLock::store_shared(&data).expect("the other server");

	let server = started(config, port).await;

	assert!(!is_link(&data.join("accounts/alice")), "moved under it");
	assert!(data.join("accounts/alice/new/1.eml").is_file());
	drop(_other);
	assert!(FileLock::store_exclusive(&data).is_err(), "no lease held");
	server.abort();
}

#[tokio::test]
async fn a_start_alone_moves_the_folders_and_then_shares_the_store() {
	let dir = tempfile::tempdir().expect("tempdir");
	let port = crate::test_support::fixtures::free_port();
	let config = with_one_folder(dir.path(), port);
	let data = dir.path().join("data");

	let server = started(config, port).await;

	assert!(is_link(&data.join("accounts/alice")));
	assert!(data.join("accounts/alice/new/1.eml").is_file());
	drop(FileLock::store_shared(&data).expect("a command beside the server"));
	assert!(FileLock::store_exclusive(&data).is_err(), "no lease held");
	server.abort();
}

#[test]
fn a_backup_runs_beside_a_starting_server() {
	let dir = tempfile::tempdir().expect("tempdir");
	// What `serve` holds from its first line until the folders are settled.
	let _starting = super::super::super::store_lease::StoreLease::take(dir.path()).expect("lease");

	FileLock::store_shared(dir.path()).expect("the lease a backup takes");
}

#[tokio::test]
async fn a_second_server_starts_beside_a_starting_server() {
	let dir = tempfile::tempdir().expect("tempdir");
	let port = crate::test_support::fixtures::free_port();
	let config = with_one_folder(dir.path(), port);
	let data = dir.path().join("data");
	let _starting = super::super::super::store_lease::StoreLease::take(&data).expect("the first");

	let second = started(config, port).await;

	assert!(!is_link(&data.join("accounts/alice")), "moved under it");
	second.abort();
}

/// A store that holds `alice` under an identifier, with her folder under the
/// name when `by_name`, and another identifier written for her afterwards.
/// Returns the identifier before, the one written, and the one held once the
/// lease settled beside another holder of the store.
async fn settled_beside_another(by_name: bool) -> [String; 3] {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = crate::directory_store::AccountStore::open(
		&data,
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
	let folder = data.join("accounts/alice");
	if by_name {
		let _ = std::fs::remove_file(&folder);
		std::fs::create_dir_all(folder.join("new")).expect("folder by name");
	}
	let held =
		|store: &crate::directory_store::AccountStore| store.accounts_with_ids()[0].1.to_string();
	let before = held(&store);
	let store = std::sync::Arc::new(store);
	let _other = FileLock::store_shared(&data).expect("status running");
	let lease = StoreLease::take(&data).expect("lease");
	let written = crate::directory_store::AccountId::new().to_string();
	let file = data.join("accounts.toml");
	let text = std::fs::read_to_string(&file).expect("accounts");
	std::fs::write(&file, text.replace(&before, &written)).expect("rewritten");

	lease.settle(&data, &store).await.expect("settle");

	drop(_other);
	assert!(FileLock::store_exclusive(&data).is_err(), "no lease held");
	[before, written, held(&store)]
}

#[tokio::test]
async fn what_was_rewritten_while_no_lease_was_held_is_read_again() {
	let [before, written, held] = settled_beside_another(true).await;

	assert_ne!(before, written);
	assert_eq!(held, written);
}

#[tokio::test]
async fn with_nothing_to_move_the_lease_is_not_touched() {
	let [before, _, held] = settled_beside_another(false).await;

	// Nothing was read again, so the store was never asked for alone.
	assert_eq!(held, before);
}

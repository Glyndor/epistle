//! The last use of an app password: kept after a successful sign-in only, apart
//! from the credentials, and gone with its credential.

use std::path::Path;
use std::sync::Arc;

use crate::config::Protocol;
use crate::directory_store::app_passwords::last_use::{LastUse, Uses};
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::directory_store::{AccountStore, AppPassword, AppPasswordStore, DynamicAccount};
use crate::test_support::fixtures;

const HOME: &str = "203.0.113.5";
const ELSEWHERE: &str = "198.51.100.7";

fn open(dir: &Path) -> Arc<AccountStore> {
	Arc::new(
		AccountStore::open(
			dir,
			vec!["example.org".to_string()],
			Default::default(),
			Vec::new(),
		)
		.expect("open store"),
	)
}

/// The account `name` with the app password `phone`, limited to `protocols`.
fn give(store: &AccountStore, name: &str, protocols: Option<Vec<Protocol>>) {
	store
		.add(DynamicAccount {
			name: name.to_string(),
			addresses: vec![format!("{name}@example.org")],
			password_hash: crate::smtp::auth::tests::base::hash(fixtures::password()),
			..DynamicAccount::default()
		})
		.expect("add account");
	store
		.add_app_password(
			name,
			AppPassword {
				label: "phone".to_string(),
				hash: crate::smtp::auth::tests::base::hash(fixtures::second_password()),
				number: 0,
				rotated_from: 0,
				expires_at: None,
				ip_cidr: None,
				save_sent: None,
				account_id: None,
				protocols,
				created_at: Some(1_000),
			},
		)
		.expect("add app password");
}

fn sign_in(
	store: &AccountStore,
	name: &str,
	secret: &str,
	from: &str,
	protocol: Protocol,
) -> Option<String> {
	store.handle().current().authenticate_with_ip(
		name,
		secret,
		Some(from.parse().expect("ip")),
		protocol,
	)
}

/// The record of `name`'s app password `label`, once the writer is done.
fn used(dir: &Path, store: &AccountStore, name: &str, label: &str) -> Option<LastUse> {
	store.flush_app_password_use();
	let passwords = crate::directory_store::AppPasswordStore::open(dir).expect("open");
	let app = passwords
		.for_account(name)
		.iter()
		.find(|app| app.label == label)?;
	Uses::load(dir).expect("load").of(name, app).cloned()
}

fn file(dir: &Path) -> String {
	std::fs::read_to_string(dir.join("app_password_use.json")).expect("use file")
}

#[test]
fn only_a_successful_sign_in_is_recorded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	give(&store, "alice", Some(vec![Protocol::Imaps]));
	let secret = fixtures::second_password();
	let wrong = sign_in(
		&store,
		"alice",
		fixtures::wrong_password(),
		HOME,
		Protocol::Imaps,
	);
	assert_eq!(wrong, None);
	assert_eq!(
		sign_in(&store, "alice", secret, HOME, Protocol::Pop3s),
		None
	);
	assert_eq!(used(dir.path(), &store, "alice", "phone"), None);

	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Imaps).is_some());
	let record = used(dir.path(), &store, "alice", "phone").expect("recorded");
	assert_eq!(record.ip, Some(HOME.parse().expect("ip")));
	assert_eq!(record.protocol, Protocol::Imaps);
	assert!(record.at > 0);
}

#[test]
fn a_failed_write_of_the_last_use_leaves_the_sign_in_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	give(&store, "alice", None);
	// A directory where the file belongs: every write fails.
	std::fs::create_dir(dir.path().join("app_password_use.json")).expect("mkdir");
	let secret = fixtures::second_password();
	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Imaps).is_some());
	store.flush_app_password_use();
	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Pop3s).is_some());
}

#[test]
fn a_use_file_that_cannot_be_understood_is_an_error_until_written_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	give(&store, "alice", None);
	std::fs::write(dir.path().join("app_password_use.json"), "not json").expect("write");
	assert!(Uses::load(dir.path()).is_err());
	let secret = fixtures::second_password();
	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Imaps).is_some());
	assert!(used(dir.path(), &store, "alice", "phone").is_some());
}

#[test]
fn revoking_an_app_password_removes_its_last_use() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	give(&store, "alice", None);
	let secret = fixtures::second_password();
	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Imaps).is_some());
	assert!(used(dir.path(), &store, "alice", "phone").is_some());
	crate::directory_store::AppPasswordStore::open(dir.path())
		.expect("open")
		.remove("alice", "phone")
		.expect("revoke");
	assert!(!file(dir.path()).contains(HOME), "{}", file(dir.path()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_the_account_removes_the_last_use_of_its_app_passwords() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	let spool = crate::storage::FsSpool::open(dir.path()).expect("spool");
	give(&store, "alice", None);
	give(&store, "bob", None);
	let secret = fixtures::second_password();
	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Imaps).is_some());
	assert!(sign_in(&store, "bob", secret, ELSEWHERE, Protocol::Imaps).is_some());
	store.flush_app_password_use();
	assert!(file(dir.path()).contains(HOME));

	remove_account(
		&store,
		&spool,
		dir.path(),
		"alice",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");

	let left = file(dir.path());
	assert!(!left.contains(HOME), "{left}");
	assert!(left.contains(ELSEWHERE), "{left}");
}

#[test]
fn a_renamed_credential_keeps_its_last_use() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	give(&store, "alice", None);
	let secret = fixtures::second_password();
	assert!(sign_in(&store, "alice", secret, HOME, Protocol::Imaps).is_some());
	store.flush_app_password_use();
	let mut passwords = AppPasswordStore::open(dir.path()).expect("open");
	let seen = passwords.for_account("alice")[0].clone();
	passwords
		.rename_read("alice", &seen, "mobile")
		.expect("rename label");
	let renamed = passwords.for_account("alice")[0].clone();
	let uses = Uses::load(dir.path()).expect("load");
	assert!(uses.of("alice", &renamed).is_some());
}

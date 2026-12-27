//! The credential mark of a dynamic account: a password change, a second
//! factor change and a sign-out move it.

use crate::config::{Account, Protocol};
use crate::directory_store::{AccountStore, DynamicAccount, StoreError};
use crate::test_support::fixtures;

const NAME: &str = "alice";

fn open(dir: &std::path::Path, static_accounts: Vec<Account>) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		static_accounts,
	)
	.expect("open store")
}

fn store(dir: &std::path::Path) -> AccountStore {
	let store = open(dir, Vec::new());
	store
		.add(DynamicAccount {
			name: NAME.to_string(),
			addresses: vec![format!("{NAME}@example.org")],
			password_hash: crate::smtp::auth::tests::base::hash(fixtures::password()),
			..DynamicAccount::default()
		})
		.expect("add alice");
	store
}

fn mark(store: &AccountStore) -> Option<u64> {
	store.handle().current().credential_mark(NAME)
}

#[test]
fn a_password_change_moves_the_credential_mark() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let before = mark(&store);
	assert!(before.is_some());
	let fresh = crate::smtp::auth::tests::base::hash("another-password-entirely");
	store.set_password_hash(NAME, fresh, None).expect("change");
	assert_ne!(mark(&store), before);
}

#[test]
fn a_second_factor_change_moves_the_credential_mark() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let before = mark(&store);
	store
		.set_totp(NAME, Some(crate::totp::encode_base32(&[9u8; 20])))
		.expect("enrol");
	assert_ne!(mark(&store), before);
}

#[test]
fn a_sign_out_moves_the_credential_mark_and_keeps_the_password() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let before = mark(&store);
	assert_eq!(store.sign_out(NAME).expect("sign out"), 1);
	assert_ne!(mark(&store), before);
	assert!(store.sign_out("nobody").is_err());
}

const SECRET: [u8; 20] = [9u8; 20];

/// The password followed by the TOTP code that is current now.
fn password_and_code() -> String {
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0);
	format!(
		"{}{:06}",
		fixtures::password(),
		crate::totp::totp(&SECRET, now)
	)
}

#[test]
fn a_sign_out_keeps_the_password_working() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.sign_out(NAME).expect("sign out");
	assert!(
		store
			.handle()
			.current()
			.authenticate(NAME, fixtures::password(), Protocol::Imaps)
			.is_some()
	);
}

#[test]
fn a_sign_out_keeps_the_second_factor_asked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store
		.set_totp(NAME, Some(crate::totp::encode_base32(&SECRET)))
		.expect("enrol");
	store.sign_out(NAME).expect("sign out");
	let directory = store.handle().current();
	assert!(
		directory
			.authenticate(NAME, fixtures::password(), Protocol::Imaps)
			.is_none()
	);
	assert!(
		directory
			.authenticate(NAME, &password_and_code(), Protocol::Imaps)
			.is_some()
	);
}

#[test]
fn a_sign_out_ends_the_session_signed_in_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let signed = store.handle().current().signed_in(NAME, Protocol::Imaps);
	assert!(store.handle().current().session_is_current(NAME, signed));
	store.sign_out(NAME).expect("sign out");
	assert!(!store.handle().current().session_is_current(NAME, signed));
}

#[test]
fn two_sign_outs_keep_the_generation_and_mark_after_a_reopen() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.sign_out(NAME).expect("first sign out");
	assert_eq!(store.sign_out(NAME).expect("second sign out"), 2);
	let expected_mark = mark(&store).expect("mark");
	assert_eq!(
		store.dynamic(NAME).expect("account").credential_generation,
		2
	);
	drop(store);

	let reopened = open(dir.path(), Vec::new());
	assert_eq!(
		reopened
			.dynamic(NAME)
			.expect("account")
			.credential_generation,
		2
	);
	assert_eq!(mark(&reopened), Some(expected_mark));
}

#[test]
fn a_sign_out_of_a_static_account_is_not_found() {
	let dir = tempfile::tempdir().expect("tempdir");
	let relay = Account {
		send: None,
		receive: None,
		display_name: None,
		name: "relay".to_string(),
		addresses: vec!["relay@example.org".to_string()],
		password_hash: Some(crate::smtp::auth::tests::base::hash(fixtures::password())),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	};
	let store = open(dir.path(), vec![relay]);
	assert!(matches!(
		store.sign_out("relay"),
		Err(StoreError::NotFound(name)) if name == "relay"
	));
}

fn add_bob(store: &AccountStore) {
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: crate::smtp::auth::tests::base::hash(fixtures::password()),
			..DynamicAccount::default()
		})
		.expect("add bob");
}

#[test]
fn a_sign_out_of_one_account_keeps_the_sessions_of_another() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	add_bob(&store);
	let bob = store.handle().current().signed_in("bob", Protocol::Imaps);
	let bob_mark = store.handle().current().credential_mark("bob");
	store.sign_out(NAME).expect("sign out alice");
	assert!(store.handle().current().session_is_current("bob", bob));
	assert_eq!(store.handle().current().credential_mark("bob"), bob_mark);
}

#[test]
fn an_account_created_again_under_the_same_name_does_not_keep_the_old_session() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let old = store.handle().current().signed_in(NAME, Protocol::Imaps);
	store.remove(NAME).expect("remove alice");
	store
		.add(DynamicAccount {
			name: NAME.to_string(),
			addresses: vec![format!("{NAME}@example.org")],
			password_hash: crate::smtp::auth::tests::base::hash(fixtures::password()),
			..DynamicAccount::default()
		})
		.expect("add alice again");
	assert!(!store.handle().current().session_is_current(NAME, old));
}

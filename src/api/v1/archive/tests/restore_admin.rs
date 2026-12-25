//! Restoring into an administrator account is for an unrestricted key only.
//! A key confined to domains gets `403` when the account is an administrator
//! and `404` when it cannot see the account; any other account answers as
//! before.

use axum::http::StatusCode;

use crate::api::ApiState;
use crate::api::api_keys::ApiKey;
use crate::api::tests::base::{TOKEN, request};
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::imap::archive;
use crate::imap::mailbox::{self, Flag, Snapshot};
use crate::storage::MessageCrypto;
use crate::util::path_component::AccountName;

const PASSWORD: &str = "a long enough password 1";
const OF_A: &str = "of-a-secret";
const OF_B: &str = "of-b-secret";
const WRITER: &str = "writer-secret";

const ADMIN_REFUSAL: &str = "an administrator account is changed only by an unrestricted key.";

fn key(label: &str, secret: &str, domains: &[&str]) -> ApiKey {
	ApiKey {
		label: label.to_string(),
		hash: crate::api::api_keys::sha256_hash(secret),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["manage:write".to_string()],
		grants: Vec::new(),
		domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
		account: None,
		auto_submitted: false,
		account_id: None,
	}
}

fn account(name: &str, address: &str) -> DynamicAccount {
	DynamicAccount {
		name: name.to_string(),
		addresses: vec![address.to_string()],
		password_hash: crate::smtp::auth::tests::base::hash(PASSWORD),
		..DynamicAccount::default()
	}
}

/// `root` is an administrator in `a.test`, `bob` a plain account in `a.test`,
/// and `dan` a plain account in `b.test`. The keys are confined to `a.test`,
/// confined to `b.test`, and unrestricted.
fn state(dir: &std::path::Path) -> ApiState {
	let domains = vec!["a.test".to_string(), "b.test".to_string()];
	let store = std::sync::Arc::new(
		AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	store.add(account("root", "root@a.test")).expect("root");
	store.add(account("bob", "bob@a.test")).expect("bob");
	store.add(account("dan", "dan@b.test")).expect("dan");
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("key store");
	for one in [
		key("of-a", OF_A, &["a.test"]),
		key("of-b", OF_B, &["b.test"]),
		key("writer", WRITER, &[]),
	] {
		keys.add(one).expect("add key");
	}
	drop(keys);
	let keyset = std::sync::Arc::new(crate::api::ApiKeySet::open(dir).expect("key set"));
	ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("spool"),
	)
	.with_directory(store.handle())
	.with_api_keys(keyset)
	.with_admins(vec!["root".to_string()])
}

/// Append one message to `account`'s INBOX and expunge it into the archive.
fn seed(dir: &std::path::Path, account: &str) -> uuid::Uuid {
	let id = mailbox::append(
		dir,
		account,
		"INBOX",
		&[],
		b"Subject: hi\r\n\r\nbody\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let mut snapshot =
		Snapshot::open_at(dir, account, "INBOX", &MessageCrypto::disabled(), 30, 1_000)
			.expect("snapshot");
	snapshot.store_flags(1, vec![Flag::Deleted]).expect("flag");
	snapshot.expunge().expect("expunge");
	id
}

fn inbox_len(dir: &std::path::Path, account: &str) -> usize {
	Snapshot::open_at(dir, account, "INBOX", &MessageCrypto::disabled(), 0, 2_000)
		.expect("snapshot")
		.len()
}

fn archived(dir: &std::path::Path, account: &str) -> Vec<uuid::Uuid> {
	archive::list(
		&AccountName::new(account)
			.expect("account")
			.root(dir)
			.expect("root"),
	)
	.expect("list")
	.into_iter()
	.map(|entry| entry.id)
	.collect()
}

async fn restore(
	app: &axum::Router,
	bearer: &str,
	account: &str,
	id: uuid::Uuid,
) -> (StatusCode, serde_json::Value) {
	request(
		app,
		"POST",
		&format!("/api/v1/accounts/{account}/archive/{id}/restore"),
		Some(bearer),
	)
	.await
}

/// A key confined to the domain of an administrator account cannot put its
/// archived mail back, and the message stays archived.
#[tokio::test]
async fn a_confined_key_does_not_restore_into_an_administrator_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = crate::api::router(state(dir.path()));
	let id = seed(dir.path(), "root");
	let (status, body) = restore(&app, OF_A, "root", id).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert_eq!(body["error"]["code"], "forbidden", "{body}");
	assert_eq!(body["error"]["message"], ADMIN_REFUSAL, "{body}");
	assert_eq!(archived(dir.path(), "root"), vec![id], "still archived");
	assert_eq!(inbox_len(dir.path(), "root"), 0, "not restored");
}

/// The same message goes back when the key is unrestricted: the refusal
/// above is the key's confinement, not the message.
#[tokio::test]
async fn an_unrestricted_key_restores_into_an_administrator_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = crate::api::router(state(dir.path()));
	let id = seed(dir.path(), "root");
	let (status, body) = restore(&app, WRITER, "root", id).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["restored_to"], "INBOX");
	assert!(archived(dir.path(), "root").is_empty());
	assert_eq!(inbox_len(dir.path(), "root"), 1);
}

/// The administrator rule is about the account, so a confined key still
/// restores into a plain account of its domain.
#[tokio::test]
async fn a_confined_key_restores_into_a_plain_account_of_its_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = crate::api::router(state(dir.path()));
	let id = seed(dir.path(), "bob");
	let (status, body) = restore(&app, OF_A, "bob", id).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(archived(dir.path(), "bob").is_empty());
	assert_eq!(inbox_len(dir.path(), "bob"), 1);
}

/// A key that cannot see the administrator account gets the `404` it gets
/// for any account outside its domains, not the `403`.
#[tokio::test]
async fn a_key_that_cannot_see_an_administrator_account_gets_404() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = crate::api::router(state(dir.path()));
	let id = seed(dir.path(), "root");
	let (status, body) = restore(&app, OF_B, "root", id).await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert_eq!(body["error"]["message"], "no such account", "{body}");
	assert_eq!(archived(dir.path(), "root"), vec![id], "still archived");
	assert_eq!(inbox_len(dir.path(), "root"), 0, "not restored");
}

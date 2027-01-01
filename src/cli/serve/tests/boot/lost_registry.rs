//! `account-ids.toml` deleted, replaced by an older copy or damaged: after a
//! real start each account reads its own mail and nobody reads the mail of a
//! removed account.

use super::super::ratelimit::{expect_reply, tls_connector, tls_session};
use super::stale_link::{Server, started_with};
use crate::directory_store::AccountStore;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALL: [&str; 3] = ["alice", "bob", "carol"];

fn put(data: &Path, name: &str, file: &str, subject: &str) {
	let inbox = data.join("accounts").join(name).join("new");
	std::fs::create_dir_all(&inbox).expect("inbox");
	let text = format!("Subject: {subject}\r\n\r\nmail\r\n");
	std::fs::write(
		inbox.join(format!("00000000-0000-7000-8000-00000000000{file}.eml")),
		text,
	)
	.expect("message");
}

/// What a start does to the identifiers and the folders, with the accounts
/// `names` in the configuration.
fn start_with(data: &Path, names: &[&str]) {
	let hash =
		crate::smtp::auth::hash_password(crate::test_support::fixtures::password()).expect("hash");
	let accounts = names
		.iter()
		.map(|name| {
			toml::from_str(&format!(
				"name = '{name}'\naddresses = ['{name}@example.org']\npassword_hash = '{hash}'\n"
			))
			.expect("account")
		})
		.collect();
	let store = AccountStore::open(
		data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		accounts,
	)
	.expect("store");
	store.assign_account_ids().expect("identifiers");
	crate::directory_store::account_layout::adopt(data, &store.accounts_with_ids())
		.expect("folders");
}

/// Three accounts moved, carol removed and her name taken again.
fn server_with_a_name_taken_again(data: &Path) {
	for name in ALL {
		put(data, name, "1", &format!("first-{name}"));
	}
	start_with(data, &ALL);
	start_with(data, &ALL[..2]);
	start_with(data, &ALL);
}

/// The subjects in the inbox of `name`, as IMAP serves them.
async fn inbox(server: &Server, name: &str) -> String {
	let mut tls = tls_session(server.imap, tls_connector(server.cert.clone())).await;
	expect_reply(&mut tls, "*").await;
	let password = crate::test_support::fixtures::password();
	tls.write_all(format!("a LOGIN {name} \"{password}\"\r\n").as_bytes())
		.await
		.expect("login");
	let login = expect_reply(&mut tls, "a").await;
	assert!(login.starts_with("a OK"), "{name}: {login}");
	tls.write_all(b"b SELECT INBOX\r\n").await.expect("select");
	let selected = expect_reply(&mut tls, "b").await;
	assert!(selected.starts_with("b OK"), "{name}: {selected}");
	tls.write_all(b"c FETCH 1:* (BODY.PEEK[])\r\nd NOOP\r\n")
		.await
		.expect("fetch");
	let mut read = Vec::new();
	let mut chunk = [0u8; 1024];
	while !String::from_utf8_lossy(&read).contains("\nd ") {
		let count = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut chunk))
			.await
			.expect("reply in time")
			.expect("read");
		assert!(count > 0, "closed");
		read.extend_from_slice(&chunk[..count]);
	}
	String::from_utf8_lossy(&read).into_owned()
}

/// The names under `accounts` and `accounts/by-id`, with where the links lead.
fn tree(data: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
	let mut found = Vec::new();
	for dir in [data.join("accounts"), data.join("accounts/by-id")] {
		for entry in std::fs::read_dir(dir).expect("list") {
			let path = entry.expect("entry").path();
			let led = std::fs::read_link(&path).ok();
			found.push((path, led));
		}
	}
	found.sort();
	found
}

async fn assert_reads(server: &Server, name: &str, subject: &str) {
	let read = inbox(server, name).await;
	assert!(
		read.contains(&format!("Subject: {subject}")),
		"{name}: {read}"
	);
}

#[tokio::test]
async fn a_deleted_registry_is_taken_back_from_the_folders() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	server_with_a_name_taken_again(&data);
	put(&data, "carol", "2", "second-carol");
	start_with(&data, &ALL);
	std::fs::remove_file(data.join("account-ids.toml")).expect("delete");

	let server = started_with(dir.path(), &ALL).await;

	assert_reads(&server, "alice", "first-alice").await;
	assert_reads(&server, "bob", "first-bob").await;
	let carol = inbox(&server, "carol").await;
	assert!(carol.contains("second-carol"), "{carol}");
	assert!(!carol.contains("first-carol"), "former mail: {carol}");
	server.task.abort();
}

#[tokio::test]
async fn an_older_copy_of_the_registry_does_not_give_a_removed_account_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	put(&data, "alice", "1", "first-alice");
	put(&data, "carol", "1", "first-carol");
	start_with(&data, &["alice", "carol"]);
	let registry = data.join("account-ids.toml");
	let older = std::fs::read(&registry).expect("copy");
	// bob is added after the copy, and carol removed and added again.
	put(&data, "bob", "1", "first-bob");
	start_with(&data, &ALL[..2]);
	start_with(&data, &ALL);
	std::fs::write(&registry, older).expect("restore");

	let server = started_with(dir.path(), &ALL).await;

	assert_reads(&server, "alice", "first-alice").await;
	assert_reads(&server, "bob", "first-bob").await;
	let carol = inbox(&server, "carol").await;
	assert!(!carol.contains("first-carol"), "former mail: {carol}");
	server.task.abort();
}

#[test]
fn a_damaged_registry_touches_nothing_and_the_named_command_repairs_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	server_with_a_name_taken_again(&data);
	let registry = data.join("account-ids.toml");
	std::fs::write(&registry, "not = [toml").expect("damage");
	let before = tree(&data);

	// Each start has a runtime of its own, so that nothing of the first
	// server is left when the second one starts.
	let first = tokio::runtime::Runtime::new().expect("runtime");
	first.block_on(async {
		let server = started_with(dir.path(), &ALL).await;
		let mut tls = tls_session(server.imap, tls_connector(server.cert.clone())).await;
		expect_reply(&mut tls, "*").await;
	});
	drop(first);
	assert_eq!(tree(&data), before);
	std::fs::rename(&registry, data.join("account-ids.toml.damaged")).expect("repair");

	let second = tokio::runtime::Runtime::new().expect("runtime");
	second.block_on(async {
		let server = started_with(dir.path(), &ALL).await;
		assert_reads(&server, "alice", "first-alice").await;
	});
}

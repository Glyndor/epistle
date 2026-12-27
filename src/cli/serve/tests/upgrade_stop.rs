//! A threads upgrade that starts after a stop was asked for ends at once and
//! writes nothing.

use super::*;
use crate::cli::serve::api_listener::spawn_threads_upgrade;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

/// Every file under `dir`, sorted.
fn files(dir: &Path) -> Vec<PathBuf> {
	let mut found = Vec::new();
	let mut pending = vec![dir.to_path_buf()];
	while let Some(next) = pending.pop() {
		for entry in std::fs::read_dir(&next).expect("read dir") {
			let path = entry.expect("entry").path();
			if path.is_dir() {
				pending.push(path);
			} else {
				found.push(path);
			}
		}
	}
	found.sort();
	found
}

#[test]
fn a_stop_set_before_the_threads_upgrade_starts_ends_it_at_once_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path();
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	))
	.expect("base config");
	let accounts = vec![crate::config::Account {
		send: None,
		receive: None,
		display_name: None,
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: None,
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	}];
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			data_dir,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			accounts,
		)
		.expect("open store"),
	);
	let before = files(data_dir);
	let stop = std::sync::Arc::new(AtomicBool::new(true));
	let crypto = crate::storage::MessageCrypto::disabled();
	let started = Instant::now();
	let handle = spawn_threads_upgrade(&config, &store, &crypto, &stop);
	handle
		.join()
		.expect("the upgrade thread ends without a panic");
	assert!(
		started.elapsed() < Duration::from_secs(5),
		"the upgrade ran on after the stop was set"
	);
	assert_eq!(files(data_dir), before, "the upgrade wrote a file");
}

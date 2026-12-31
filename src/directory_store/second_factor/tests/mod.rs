//! A code serves once, and recovery codes stand in for it.

use std::path::Path;

use crate::config::Protocol;
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::smtp::auth::tests::base::{fixture_password, hash};
use crate::test_support::fixtures;

mod activation;
mod dropped;
mod pending;
mod recovery;
mod replay;
mod shared;
mod stored_cost;
mod unreadable;
mod unsynced;

fn open(dir: &Path) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store")
}

fn secret() -> String {
	crate::totp::encode_base32(&fixtures::bytes::<20>())
}

/// A store in `dir` holding `bob`, with no second factor.
fn store_with_bob(dir: &Path) -> AccountStore {
	let store = open(dir);
	add_bob(&store);
	store
}

/// Add an account named `bob`, which holds no second factor.
fn add_bob(store: &AccountStore) {
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add bob");
}

/// The code of `secret` at `later` seconds from now.
fn code(secret: &str, later: u64) -> String {
	let key = crate::totp::decode_base32_secret(secret).expect("base32");
	format!(
		"{:06}",
		crate::totp::totp(&key, crate::limits::epoch_now() + later)
	)
}

/// Whether `bob` signs in with his password followed by `tail`.
fn signs_in(store: &AccountStore, tail: &str, protocol: Protocol) -> bool {
	let typed = format!("{}{tail}", fixture_password());
	store
		.handle()
		.current()
		.authenticate("bob", &typed, protocol)
		.is_some()
}

//! What a hold of the accounts lists, and how long it waits for one.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use super::base::static_account;
use super::*;

fn open(data: &Path) -> AccountStore {
	AccountStore::open(
		data,
		vec!["example.org".to_string()],
		HashMap::new(),
		vec![static_account()],
	)
	.expect("open store")
}

#[test]
fn a_hold_lists_the_static_accounts_and_then_the_dynamic_ones() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	crate::test_support::accounts::add(&store, "bob");
	store.assign_account_ids().expect("ids");
	let held = store.hold_accounts().expect("hold");
	let listed = held.accounts_with_ids();
	let named: Vec<(&str, &[String])> = listed
		.iter()
		.map(|(name, addresses, _)| (name.as_str(), addresses.as_slice()))
		.collect();
	assert_eq!(
		named,
		[
			("alice", &["alice@example.org".to_string()][..]),
			("bob", &["bob@example.org".to_string()][..]),
		]
	);
	for (name, _, id) in &listed {
		assert!(id.is_some(), "{name}");
		assert_eq!(*id, held.id_of(name), "{name}");
	}
}

#[test]
fn a_hold_that_another_keeps_is_given_up_after_the_wait() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path());
	let other = open(dir.path());
	let held = other.hold_accounts().expect("hold");
	let wait = Duration::from_millis(50);
	let started = Instant::now();
	// Another thread waits: the one that holds may not ask for the lock again.
	let result = std::thread::scope(|scope| {
		scope
			.spawn(|| store.hold_accounts_within(wait).map(drop))
			.join()
			.expect("waiter")
	});
	assert!(
		matches!(result, Err(StoreError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
	);
	assert!(started.elapsed() < Duration::from_secs(1));
	drop(held);
	drop(store.hold_accounts_within(wait).expect("free"));
}

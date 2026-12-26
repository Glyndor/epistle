//! The bound on what is kept in memory of all the accounts together.

use std::path::PathBuf;

use super::*;
use crate::imap::threads::cache::{CACHES, Registry, own_bound};
use crate::util::path_component::AccountName;

/// Keep `records` records for the account `name`.
fn fill(registry: &Registry, name: &str, records: usize) -> PathBuf {
	let path = PathBuf::from(name);
	let lease = registry.lease(&path);
	let mut cache = lease.lock();
	for _ in 0..records {
		cache.add(Uuid::now_v7(), Uuid::now_v7());
	}
	drop(cache);
	path
}

#[test]
fn the_account_used_the_longest_ago_leaves_memory_first() {
	let registry = Registry::new(10);
	let first = fill(&registry, "first", 4);
	let second = fill(&registry, "second", 4);
	// Used again: the second is now the older of the two.
	drop(registry.lease(&first));
	let third = fill(&registry, "third", 4);
	assert!(registry.holds(&first));
	assert!(!registry.holds(&second));
	assert!(registry.holds(&third));
}

#[test]
fn an_account_in_use_stays() {
	let registry = Registry::new(10);
	let first = fill(&registry, "first", 4);
	let in_use = registry.lease(&first);
	let second = fill(&registry, "second", 4);
	let third = fill(&registry, "third", 4);
	assert!(registry.holds(&first));
	assert!(!registry.holds(&second));
	assert!(registry.holds(&third));
	assert_eq!(in_use.lock().order.len(), 4);
}

#[test]
fn an_account_over_the_bound_on_its_own_drops_its_index_and_no_other_account() {
	let registry = Registry::new(10);
	let small = fill(&registry, "small", 4);
	let large = fill(&registry, "large", 11);
	assert!(registry.holds(&small));
	assert_eq!(registry.lease(&large).lock().order.len(), 0);
}

#[test]
fn an_account_larger_than_the_bound_still_has_its_threads() {
	let (dir, crypto) = plain();
	own_bound::OWN.set(Some(2));
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let second = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	let third = append(dir.path(), &message("3", "Re: Plan", "<2@x>"), &crypto);
	let root = AccountName::new("alice")
		.expect("name")
		.root(dir.path())
		.expect("root");
	assert!(CACHES.holds(root.as_path()));
	assert_eq!(
		CACHES.lease(root.as_path()).lock().order.len(),
		0,
		"not kept"
	);
	let threads = Threads::current(dir.path(), "alice", &crypto).expect("threads");
	for id in [first, second, third] {
		assert_eq!(threads.of(id), Some(first));
	}
	own_bound::OWN.set(None);
}

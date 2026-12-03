//! The lookup of the identifier of an account by its name.

use super::fixtures::{dynamic, open};

#[test]
fn a_name_that_differs_only_in_capitals_finds_the_same_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add bob");
	let id = store.account_id("bob").expect("bob has an identifier");
	assert_eq!(store.account_id("BOB"), Some(id));
	assert_eq!(store.account_id("Bob"), Some(id));
	assert_eq!(store.account_id("nobody"), None);
}

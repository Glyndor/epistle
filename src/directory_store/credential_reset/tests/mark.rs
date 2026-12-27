//! The mark of an account whose credential is stored as text.

use std::collections::HashSet;

use super::digest_mark;
use crate::test_support::fixtures::fresh_secret;

#[test]
fn every_stored_form_of_a_credential_has_its_own_mark_and_never_zero() {
	let secret = fresh_secret();
	let other = fresh_secret();
	// argon2id (two secrets, and one secret under two salts), the prefixed
	// SHA-256 form, an account with no hash, and one kept in LDAP.
	let stored = [
		crate::smtp::auth::tests::base::hash(&secret),
		crate::smtp::auth::tests::base::hash(&other),
		crate::smtp::auth::tests::base::hash(&secret),
		crate::api::api_keys::sha256_hash(&secret),
		crate::api::api_keys::sha256_hash(&other),
		String::new(),
		"ldap".to_string(),
	];

	let marks: HashSet<u64> = stored.iter().map(|text| digest_mark(text)).collect();

	assert_eq!(marks.len(), stored.len());
	assert!(!marks.contains(&0));
	// The mark of a stored credential holds while it is the one stored.
	assert_eq!(digest_mark(&stored[0]), digest_mark(&stored[0].clone()));
}

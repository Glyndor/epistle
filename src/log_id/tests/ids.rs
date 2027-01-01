//! The pseudonym of an account identifier, and how a name finds it.

use super::Pseudonymizer;
use crate::directory_store::AccountId;

fn is_id_pseudonym(text: &str) -> bool {
	text.strip_prefix("acct-").is_some_and(|rest| {
		rest.len() == 32
			&& rest
				.chars()
				.all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
	})
}

#[test]
fn identifier_pseudonym_has_the_documented_shape() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let id = AccountId::new();
	let shown = pseudonymizer.of(&id);
	assert!(
		is_id_pseudonym(&shown),
		"pseudonym does not match acct-<32 hex>"
	);
	assert!(
		!shown.contains(&id.to_string().replace('-', "")),
		"pseudonym must not contain the identifier"
	);
}

#[test]
fn identifier_pseudonym_is_stable_and_differs_between_identifiers_and_keys() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let (first, second) = (AccountId::new(), AccountId::new());
	assert_eq!(pseudonymizer.of(&first), pseudonymizer.of(&first));
	assert_ne!(pseudonymizer.of(&first), pseudonymizer.of(&second));
	let other = Pseudonymizer::with_key([8u8; 32]);
	assert_ne!(pseudonymizer.of(&first), other.of(&first));
}

#[test]
fn identifier_pseudonym_matches_an_independent_hmac() {
	let key = [9u8; 32];
	let id = AccountId::new();
	let tag = ring::hmac::sign(
		&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key),
		id.as_bytes(),
	);
	let expected: String = tag.as_ref()[..16]
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	assert_eq!(
		Pseudonymizer::with_key(key).of(&id),
		format!("acct-{expected}")
	);
}

#[test]
fn the_two_formats_differ_and_the_legacy_one_still_works() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let id = AccountId::new();
	let legacy = pseudonymizer.legacy("alice");
	assert_eq!(legacy.len(), "acct-".len() + 12);
	assert_eq!(legacy, pseudonymizer.account("alice"), "unbound name");
	assert_ne!(legacy, pseudonymizer.of(&id));
	assert!(!legacy.contains("alice"));
}

#[test]
fn a_bound_name_is_shown_by_its_identifier() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let id = AccountId::new();
	pseudonymizer.bind("alice", id);
	assert_eq!(pseudonymizer.account("alice"), pseudonymizer.of(&id));
	assert_eq!(pseudonymizer.account("bob"), pseudonymizer.legacy("bob"));
	pseudonymizer.unbind("alice");
	assert_eq!(
		pseudonymizer.account("alice"),
		pseudonymizer.legacy("alice")
	);
}

#[test]
fn a_recreated_account_has_another_pseudonym() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	pseudonymizer.bind("alice", AccountId::new());
	let before = pseudonymizer.account("alice");
	pseudonymizer.unbind("alice");
	pseudonymizer.bind("alice", AccountId::new());
	assert_ne!(before, pseudonymizer.account("alice"));
}

#[test]
fn load_ids_replaces_what_was_known() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	pseudonymizer.bind("alice", AccountId::new());
	let bob = AccountId::new();
	pseudonymizer.load_ids([("bob".to_string(), bob)]);
	assert_eq!(pseudonymizer.account("bob"), pseudonymizer.of(&bob));
	assert_eq!(
		pseudonymizer.account("alice"),
		pseudonymizer.legacy("alice")
	);
}

#[test]
fn path_shows_the_identifier_pseudonym_of_a_bound_account() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let id = AccountId::new();
	pseudonymizer.bind("alice", id);
	let shown = pseudonymizer.path(std::path::Path::new("/d/accounts/alice/new/x.eml"));
	assert_eq!(
		shown,
		format!("/d/accounts/{}/new/x.eml", pseudonymizer.of(&id))
	);
}

#[test]
fn an_account_called_by_id_is_hidden_and_only_the_marked_container_is_not() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let dir = tempfile::tempdir().expect("tempdir");
	let accounts = dir.path().join("accounts");
	std::fs::create_dir_all(accounts.join("by-id")).expect("folders");
	let inside = "018f2f4e-1111-7222-8333-444455556666/x.eml";
	let path = accounts.join("by-id").join(inside);

	let shown = pseudonymizer.path(&path);
	assert!(!shown.contains("accounts/by-id"), "{shown}");

	std::fs::write(accounts.join("by-id/.by-id"), "").expect("mark");
	let shown = pseudonymizer.path(&path);
	assert!(shown.contains("accounts/by-id/"), "{shown}");
	assert!(!shown.contains("018f2f4e"), "{shown}");
	let shown = pseudonymizer.path(&accounts.join("by-id/alice/new"));
	assert!(!shown.contains("alice"), "{shown}");
}

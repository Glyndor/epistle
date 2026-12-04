//! Whether a record still belongs to the account that holds a name.

use crate::directory_store::{AccountId, same_holder};

#[test]
fn the_same_identifier_is_the_same_holder() {
	let id = AccountId::new();
	assert!(same_holder(Some(id), Some(id)));
}

#[test]
fn two_different_identifiers_are_two_holders() {
	assert!(!same_holder(Some(AccountId::new()), Some(AccountId::new())));
}

#[test]
fn a_missing_identifier_on_either_side_cannot_tell_the_holders_apart() {
	let id = AccountId::new();
	assert!(same_holder(None, Some(id)));
	assert!(same_holder(Some(id), None));
	assert!(same_holder(None, None));
}

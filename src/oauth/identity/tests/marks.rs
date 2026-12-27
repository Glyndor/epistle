//! The credential mark a token of the built-in server carries in `cg`, and
//! whether the account it names still holds that mark.

use super::*;
use crate::directory_store::AccountId;
use crate::smtp::directory::Directory;
use serde_json::{Value, json};

fn own_identity(raw: Value) -> Result<Verified, Refusal> {
	IdentityPolicy {
		own_tokens: true,
		..IdentityPolicy::default()
	}
	.identity(&Claims { raw })
}

#[test]
fn a_cg_text_number_is_the_credential_mark_of_the_token() {
	assert_eq!(
		own_identity(json!({"sub": "alice", "cg": "42"})),
		Ok(Verified::Account {
			name: "alice".to_string(),
			id: None,
			mark: Some(42),
		})
	);
	assert_eq!(
		own_identity(json!({"sub": "alice", "cg": "18446744073709551615"})),
		Ok(Verified::Account {
			name: "alice".to_string(),
			id: None,
			mark: Some(u64::MAX),
		})
	);
}

#[test]
fn a_cg_that_is_not_a_text_u64_is_refused_as_a_bad_account_id() {
	for cg in [
		json!(42),
		json!(""),
		json!(null),
		json!("18446744073709551616"),
	] {
		assert_eq!(
			own_identity(json!({"sub": "alice", "cg": cg})),
			Err(Refusal::BadAccountId),
			"{cg}"
		);
	}
}

fn directory(id: AccountId, mark: u64) -> Directory {
	Directory::default()
		.with_password_hashes([("alice".to_string(), "invented-hash".to_string())])
		.with_account_ids([("alice".to_string(), id)])
		.with_credential_marks([("alice".to_string(), mark)])
}

#[test]
fn a_token_with_the_mark_of_the_account_names_it() {
	let id = AccountId::new();
	let verified = Verified::Account {
		name: "alice".to_string(),
		id: Some(id),
		mark: Some(7),
	};
	assert_eq!(
		verified.account(&directory(id, 7)),
		Some("alice".to_string())
	);
}

#[test]
fn a_token_with_another_mark_names_nobody() {
	let id = AccountId::new();
	let verified = Verified::Account {
		name: "alice".to_string(),
		id: Some(id),
		mark: Some(7),
	};
	assert_eq!(verified.account(&directory(id, 8)), None);
}

#[test]
fn a_token_without_a_mark_names_the_account_that_holds_its_identifier() {
	let id = AccountId::new();
	let verified = Verified::Account {
		name: "alice".to_string(),
		id: Some(id),
		mark: None,
	};
	assert_eq!(
		verified.account(&directory(id, 8)),
		Some("alice".to_string())
	);
	assert_eq!(verified.account(&directory(AccountId::new(), 8)), None);
}

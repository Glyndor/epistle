//! The credential mark of each account a session may hold, as the builder
//! lists it: a dynamic account's generation, a digest of the hash for a static
//! or SQL account.

use std::collections::HashMap;

use super::credential_marks;
use crate::config::Account;
use crate::directory_store::credential_reset::digest_mark;
use crate::directory_store::{DynamicAccount, SqlAccount};

fn static_alice(password_hash: Option<&str>) -> Account {
	Account {
		send: None,
		receive: None,
		display_name: None,
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: password_hash.map(str::to_string),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	}
}

fn sql_alice(password_hash: Option<&str>) -> SqlAccount {
	SqlAccount {
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: password_hash.map(str::to_string),
	}
}

fn dynamic_alice(credential_generation: u64) -> DynamicAccount {
	DynamicAccount {
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: "invented-hash-one".to_string(),
		credential_generation,
		..DynamicAccount::default()
	}
}

#[test]
fn a_dynamic_account_takes_the_mark_of_a_static_one_of_the_same_name() {
	let statics = [static_alice(Some("invented-hash-static"))];
	let dynamic = [dynamic_alice(7)];
	let marks: HashMap<String, u64> = credential_marks(&[], &[], &statics, &dynamic)
		.into_iter()
		.collect();
	assert_eq!(marks.get("alice"), Some(&7));
	assert_ne!(
		marks.get("alice"),
		Some(&digest_mark("invented-hash-static"))
	);
}

#[test]
fn a_sql_account_whose_hash_changes_gets_another_mark() {
	let before = credential_marks(&[], &[sql_alice(Some("invented-hash-one"))], &[], &[]);
	let after = credential_marks(&[], &[sql_alice(Some("invented-hash-two"))], &[], &[]);
	assert_eq!(
		before,
		vec![("alice".to_string(), digest_mark("invented-hash-one"))]
	);
	assert_eq!(
		after,
		vec![("alice".to_string(), digest_mark("invented-hash-two"))]
	);
	assert_ne!(before, after);
}

#[test]
fn an_account_without_a_hash_gets_the_mark_of_the_empty_hash() {
	let sql = credential_marks(&[], &[sql_alice(None)], &[], &[]);
	let statics = credential_marks(&[], &[], &[static_alice(None)], &[]);
	assert_eq!(sql, vec![("alice".to_string(), digest_mark(""))]);
	assert_eq!(statics, vec![("alice".to_string(), digest_mark(""))]);
}

#[test]
fn a_passwordless_static_account_does_not_hide_the_hash_of_a_sql_one() {
	let before = credential_marks(
		&[],
		&[sql_alice(Some("invented-hash-one"))],
		&[static_alice(None)],
		&[],
	);
	let after = credential_marks(
		&[],
		&[sql_alice(Some("invented-hash-two"))],
		&[static_alice(None)],
		&[],
	);
	assert_eq!(
		before,
		vec![("alice".to_string(), digest_mark("invented-hash-one"))]
	);
	assert_eq!(
		after,
		vec![("alice".to_string(), digest_mark("invented-hash-two"))]
	);
	assert_ne!(before, after);
}

#[test]
fn a_static_account_with_a_hash_keeps_its_mark_over_the_sql_one() {
	let marks: HashMap<String, u64> = credential_marks(
		&[],
		&[sql_alice(Some("invented-hash-one"))],
		&[static_alice(Some("invented-hash-static"))],
		&[],
	)
	.into_iter()
	.collect();
	assert_eq!(
		marks.get("alice"),
		Some(&digest_mark("invented-hash-static"))
	);
}

#[test]
fn an_account_created_again_under_the_same_name_gets_another_mark() {
	use crate::directory_store::AccountId;
	let mut first = dynamic_alice(0);
	first.id = Some(AccountId::new());
	let mut second = dynamic_alice(0);
	second.id = Some(AccountId::new());
	let before = credential_marks(&[], &[], &[], &[first]);
	let after = credential_marks(&[], &[], &[], &[second]);
	assert_eq!(before.len(), 1);
	assert_eq!(after.len(), 1);
	assert_ne!(before, after);
}

fn ldap_carol() -> crate::directory_store::ldap::LdapAccount {
	crate::directory_store::ldap::LdapAccount {
		name: "carol".to_string(),
		addresses: vec!["carol@example.org".to_string()],
	}
}

#[test]
fn an_ldap_account_gets_the_fixed_mark_of_the_ldap_source() {
	let marks = credential_marks(&[ldap_carol()], &[], &[], &[]);
	assert_eq!(marks, vec![("carol".to_string(), digest_mark("ldap"))]);
}

#[test]
fn an_ldap_account_absent_from_the_second_load_has_no_mark() {
	let first = credential_marks(&[ldap_carol()], &[], &[], &[]);
	let second = credential_marks(&[], &[], &[], &[]);
	assert_eq!(first.len(), 1);
	assert!(second.iter().all(|(name, _)| name != "carol"));
}

#[test]
fn an_ldap_and_a_sql_account_of_one_name_keep_the_sql_hash_mark() {
	let marks: HashMap<String, u64> = credential_marks(
		&[ldap_carol()],
		&[SqlAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: Some("invented-hash-one".to_string()),
		}],
		&[],
		&[],
	)
	.into_iter()
	.collect();
	assert_eq!(marks.get("carol"), Some(&digest_mark("invented-hash-one")));
}

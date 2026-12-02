//! SQL and LDAP account names are kept exactly as the source gave them, and
//! two rows that differ only in case are both kept (the loader only warns).

use std::path::Path;

use super::*;

fn open_store(dir: &Path) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store")
}

fn sql_row(name: &str, address: &str) -> SqlAccount {
	SqlAccount {
		name: name.to_string(),
		addresses: vec![address.to_string()],
		password_hash: None,
	}
}

fn ldap_row(name: &str, address: &str) -> LdapAccount {
	LdapAccount {
		name: name.to_string(),
		addresses: vec![address.to_string()],
	}
}

#[test]
fn sql_and_ldap_names_keep_their_case() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.set_sql_accounts(vec![sql_row("J_Smith", "j_smith@example.org")]);
	store.set_ldap_accounts(vec![ldap_row("Ana.Lopez", "ana.lopez@example.org")]);
	assert_eq!(store.sql_accounts.read().expect("lock")[0].name, "J_Smith");
	assert_eq!(
		store.ldap_accounts.read().expect("lock")[0].name,
		"Ana.Lopez"
	);
}

#[test]
fn sql_rows_that_differ_only_in_case_are_both_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.set_sql_accounts(vec![
		sql_row("Dup", "first@example.org"),
		sql_row("dup", "second@example.org"),
	]);
	let kept = store.sql_accounts.read().expect("lock").clone();
	let names: Vec<&str> = kept.iter().map(|a| a.name.as_str()).collect();
	assert_eq!(names, ["Dup", "dup"]);
}

#[test]
fn ldap_rows_that_differ_only_in_case_are_both_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.set_ldap_accounts(vec![
		ldap_row("Eve", "eve1@example.org"),
		ldap_row("eve", "eve2@example.org"),
		ldap_row("eve", "eve3@example.org"),
	]);
	assert_eq!(store.ldap_accounts.read().expect("lock").len(), 3);
}

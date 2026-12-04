//! The identifier of the accounts that the SQL and LDAP directories list.

use super::fixtures::{dynamic, open};
use crate::directory_store::account_id::registry::{self, Registry, Source};
use crate::directory_store::{LdapAccount, SqlAccount};

fn sql(name: &str) -> SqlAccount {
	SqlAccount {
		name: name.to_string(),
		addresses: vec![format!("{name}@example.org")],
		password_hash: None,
	}
}

fn ldap(name: &str) -> LdapAccount {
	LdapAccount {
		name: name.to_string(),
		addresses: vec![format!("{name}@example.org")],
	}
}

/// The registry of the external directories under `dir`.
fn external(dir: &std::path::Path) -> Registry {
	Registry::load(&registry::external_path(dir)).expect("external registry")
}

#[test]
fn a_listed_account_gets_an_identifier_that_every_load_and_start_keeps() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	assert_eq!(store.account_id("sqluser"), None);

	store.set_sql_accounts(vec![sql("sqluser")]);
	let id = store.account_id("sqluser").expect("listed, so it has one");
	assert_eq!(
		external(dir.path())
			.live(Source::Sql, "sqluser")
			.map(|entry| entry.id),
		Some(id)
	);

	let written = std::fs::read(registry::external_path(dir.path())).expect("file");
	store.set_sql_accounts(vec![sql("sqluser")]);
	assert_eq!(store.account_id("sqluser"), Some(id), "a reload keeps it");
	assert_eq!(
		std::fs::read(registry::external_path(dir.path())).expect("file"),
		written,
		"a load that changes nothing leaves the file alone"
	);

	let restarted = open(dir.path(), &[]);
	restarted.assign_account_ids().expect("assign");
	restarted.set_sql_accounts(vec![sql("sqluser")]);
	assert_eq!(
		restarted.account_id("sqluser"),
		Some(id),
		"a start keeps it"
	);
}

#[test]
fn an_ldap_account_is_given_one_as_well_and_the_startup_pass_does_not_retire_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_ldap_accounts(vec![ldap("ldapuser")]);
	let id = store.account_id("ldapuser").expect("listed, so it has one");
	assert_eq!(
		external(dir.path())
			.live(Source::Ldap, "ldapuser")
			.map(|entry| entry.id),
		Some(id)
	);

	let summary = store.assign_account_ids().expect("assign again");
	assert!(!summary.changed(), "{summary:?}");
	assert_eq!(store.account_id("ldapuser"), Some(id));
	assert!(!external(dir.path()).is_tombstoned(id));
}

#[test]
fn the_main_registry_does_not_hold_the_external_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("sqluser")]);
	store.set_ldap_accounts(vec![ldap("ldapuser")]);
	let main = Registry::load(&registry::path(dir.path())).expect("registry");
	assert!(
		main.accounts
			.iter()
			.all(|entry| { matches!(entry.source, Source::Dynamic | Source::Static) })
	);
	assert!(
		main.live(Source::Sql, "sqluser").is_none()
			&& main.live(Source::Ldap, "ldapuser").is_none()
	);
}

#[test]
fn a_name_that_leaves_the_directory_is_retired_and_gets_a_new_identifier_when_it_returns() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("sqluser"), sql("sqlstays")]);
	let old = store.account_id("sqluser").expect("first identifier");
	let stays = store.account_id("sqlstays").expect("identifier");

	store.set_sql_accounts(vec![sql("sqlstays")]);
	assert_eq!(store.account_id("sqluser"), None);
	assert!(external(dir.path()).is_tombstoned(old));
	assert_eq!(store.account_id("sqlstays"), Some(stays));

	store.set_sql_accounts(vec![sql("sqluser"), sql("sqlstays")]);
	let fresh = store.account_id("sqluser").expect("listed again");
	assert_ne!(fresh, old, "a name that comes back is not the old account");
	assert!(!external(dir.path()).is_tombstoned(fresh));
}

#[test]
fn a_name_that_a_static_or_a_dynamic_account_holds_gets_no_external_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &["fixed"]);
	store.add(dynamic("made")).expect("add");
	store.assign_account_ids().expect("assign");
	let fixed = store.account_id("fixed");
	let made = store.account_id("made");

	store.set_sql_accounts(vec![sql("fixed"), sql("made"), sql("sqlonly")]);
	store.set_ldap_accounts(vec![ldap("sqlonly"), ldap("ldaponly")]);
	assert_eq!(store.account_id("fixed"), fixed);
	assert_eq!(store.account_id("made"), made);
	let registry = external(dir.path());
	assert!(registry.live(Source::Sql, "fixed").is_none());
	assert!(registry.live(Source::Sql, "made").is_none());
	assert!(registry.live(Source::Sql, "sqlonly").is_some());
	assert!(
		registry.live(Source::Ldap, "sqlonly").is_none(),
		"the SQL directory wins a name over the LDAP one"
	);
	assert!(registry.live(Source::Ldap, "ldaponly").is_some());
}

#[test]
fn a_store_that_never_assigned_identifiers_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.set_sql_accounts(vec![sql("sqluser")]);
	assert_eq!(store.account_id("sqluser"), None);
	assert!(!registry::external_path(dir.path()).exists());
}

#[test]
fn an_unreadable_registry_is_left_alone_and_the_accounts_keep_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = registry::external_path(dir.path());
	std::fs::write(&path, "this is [not toml").expect("garbage");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("sqluser")]);
	assert_eq!(store.account_id("sqluser"), None);
	assert_eq!(
		std::fs::read_to_string(&path).expect("file"),
		"this is [not toml"
	);
}

#[test]
fn the_name_is_found_exactly_and_without_regard_to_case() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("J_Smith")]);
	let id = store.account_id("J_Smith").expect("exact name");
	assert_eq!(store.account_id("j_smith"), Some(id));
	assert_eq!(store.account_id("nobody"), None);
}

#[test]
fn the_reverse_lookup_of_a_log_pseudonym_covers_the_external_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("sqluser"), sql("sqlstays")]);
	let id = store.account_id("sqluser").expect("identifier");
	let found = store.accounts_with_id(|held| *held == id).expect("lookup");
	assert_eq!(found.len(), 1);
	assert_eq!((found[0].name.as_str(), found[0].exists), ("sqluser", true));

	store.set_sql_accounts(vec![sql("sqlstays")]);
	let found = store.accounts_with_id(|held| *held == id).expect("lookup");
	assert_eq!(found.len(), 1);
	assert_eq!(
		(found[0].name.as_str(), found[0].exists),
		("sqluser", false)
	);
}

fn sql_named(prefix: &str, count: usize) -> Vec<SqlAccount> {
	(0..count).map(|n| sql(&format!("{prefix}{n}"))).collect()
}

#[test]
fn a_short_load_retires_nothing_and_the_identifiers_come_back_unchanged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(sql_named("shortuser", 6));
	let ids: Vec<_> = (0..6)
		.map(|n| {
			store
				.account_id(&format!("shortuser{n}"))
				.expect("identifier")
		})
		.collect();

	store.set_sql_accounts(sql_named("shortuser", 2));
	let registry = external(dir.path());
	for (n, id) in ids.iter().enumerate() {
		assert!(!registry.is_tombstoned(*id), "shortuser{n} was retired");
	}

	store.set_sql_accounts(sql_named("shortuser", 6));
	for (n, id) in ids.iter().enumerate() {
		assert_eq!(store.account_id(&format!("shortuser{n}")), Some(*id));
	}
}

#[test]
fn a_load_that_lists_half_or_more_retires_the_names_it_misses() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(sql_named("halfuser", 6));
	let ids: Vec<_> = (0..6)
		.map(|n| {
			store
				.account_id(&format!("halfuser{n}"))
				.expect("identifier")
		})
		.collect();

	store.set_sql_accounts(sql_named("halfuser", 4));
	let registry = external(dir.path());
	assert!(registry.is_tombstoned(ids[4]) && registry.is_tombstoned(ids[5]));
	assert!(!registry.is_tombstoned(ids[0]) && !registry.is_tombstoned(ids[3]));
	assert_eq!(store.account_id("halfuser4"), None);
}

#[test]
fn a_directory_known_by_three_names_that_lists_one_keeps_every_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(sql_named("fewuser", 3));
	let ids: Vec<_> = (0..3)
		.map(|n| {
			store
				.account_id(&format!("fewuser{n}"))
				.expect("identifier")
		})
		.collect();
	let written = std::fs::read(registry::external_path(dir.path())).expect("file");

	store.set_sql_accounts(sql_named("fewuser", 1));
	let registry = external(dir.path());
	assert!(ids.iter().all(|id| !registry.is_tombstoned(*id)));
	assert_eq!(
		std::fs::read(registry::external_path(dir.path())).expect("file"),
		written,
		"a short load leaves the file as it was"
	);
}

#[test]
fn a_directory_known_by_one_name_that_lists_none_keeps_its_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(sql_named("soleuser", 1));
	let id = store.account_id("soleuser0").expect("identifier");

	store.set_sql_accounts(Vec::new());
	assert!(!external(dir.path()).is_tombstoned(id));
	store.set_sql_accounts(sql_named("soleuser", 1));
	assert_eq!(store.account_id("soleuser0"), Some(id));
}

#[test]
fn a_directory_known_by_two_names_that_lists_one_retires_the_other() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(sql_named("pairuser", 2));
	let ids: Vec<_> = (0..2)
		.map(|n| {
			store
				.account_id(&format!("pairuser{n}"))
				.expect("identifier")
		})
		.collect();

	store.set_sql_accounts(sql_named("pairuser", 1));
	let registry = external(dir.path());
	assert!(!registry.is_tombstoned(ids[0]) && registry.is_tombstoned(ids[1]));
}

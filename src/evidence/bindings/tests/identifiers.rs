use std::os::unix::fs::PermissionsExt;

use super::*;

fn bind(dir: &Path, name: &str, id: Option<AccountId>) {
	update_with_ids(
		dir,
		|_| id,
		|bindings| {
			bindings
				.accounts
				.insert(name.into(), MailClass::Transactional);
		},
	)
	.expect("update");
}

#[test]
fn the_identifier_is_written_beside_the_name_and_the_bindings_file_is_unchanged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	bind(dir.path(), "notices", Some(id));
	assert_eq!(ids::load(dir.path()).accounts.get("notices"), Some(&id));
	// The file an older release reads has the shape it always had.
	let text = std::fs::read_to_string(dir.path().join(FILE)).expect("read");
	assert!(!text.contains(&id.to_string()), "{text}");
	let value: serde_json::Value = serde_json::from_str(&text).expect("json");
	let mut keys: Vec<_> = value.as_object().expect("object").keys().cloned().collect();
	keys.sort();
	assert_eq!(keys, ["accounts", "credentials"]);
	let mode = std::fs::metadata(dir.path().join(ids::FILE))
		.expect("stat")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_file_with_no_identifiers_is_read_by_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	update(dir.path(), |bindings| {
		bindings
			.accounts
			.insert("notices".into(), MailClass::Transactional);
	})
	.expect("update");
	assert!(!dir.path().join(ids::FILE).exists());
	let set = BindingSet::open(dir.path()).expect("open");
	assert_eq!(
		set.account_as("notices", Some(AccountId::new())),
		Some(MailClass::Transactional)
	);
	assert_eq!(
		set.account_as("notices", None),
		Some(MailClass::Transactional)
	);
}

#[test]
fn a_name_that_is_reused_by_another_account_does_not_inherit_the_class() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = AccountId::new();
	bind(dir.path(), "notices", Some(first));
	let set = BindingSet::open(dir.path()).expect("open");
	assert_eq!(
		set.account_as("NOTICES", Some(first)),
		Some(MailClass::Transactional)
	);
	assert_eq!(set.account_as("notices", Some(AccountId::new())), None);
	// An account whose identifier is not known yet is read by name.
	assert_eq!(
		set.account_as("notices", None),
		Some(MailClass::Transactional)
	);
}

#[test]
fn an_unchanged_binding_keeps_its_identifier_and_a_removed_one_loses_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = AccountId::new();
	bind(dir.path(), "notices", Some(first));
	// Another edit, made by a process that knows another identifier for the
	// name, does not hand the old binding to the new account.
	update_with_ids(
		dir.path(),
		|_| Some(AccountId::new()),
		|bindings| {
			bindings
				.credentials
				.insert("api:x".into(), MailClass::Marketing);
		},
	)
	.expect("credential");
	assert_eq!(ids::load(dir.path()).accounts.get("notices"), Some(&first));
	update(dir.path(), |bindings| {
		bindings.accounts.remove("notices");
	})
	.expect("remove");
	assert!(ids::load(dir.path()).accounts.is_empty());
	assert!(!dir.path().join(ids::FILE).exists());
}

#[test]
fn a_binding_changed_by_an_account_with_no_identifier_drops_the_old_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	bind(dir.path(), "notices", Some(AccountId::new()));
	update_with_ids(
		dir.path(),
		|_| None,
		|bindings| {
			bindings
				.accounts
				.insert("notices".into(), MailClass::Marketing);
		},
	)
	.expect("rebind");
	assert!(ids::load(dir.path()).accounts.is_empty());
}

#[test]
fn an_identifiers_file_that_cannot_be_read_leaves_the_bindings_in_force() {
	let dir = tempfile::tempdir().expect("tempdir");
	bind(dir.path(), "notices", Some(AccountId::new()));
	std::fs::write(dir.path().join(ids::FILE), "not json").expect("write");
	let set = BindingSet::open(dir.path()).expect("open");
	assert_eq!(
		set.account_as("notices", Some(AccountId::new())),
		Some(MailClass::Transactional)
	);
	assert!(set.error().is_none());
}

#[test]
fn an_identifiers_file_that_cannot_be_used_is_not_written_again_by_a_later_update() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = AccountId::new();
	bind(dir.path(), "notices", Some(first));
	let path = dir.path().join(ids::FILE);
	std::fs::write(&path, "not json").expect("damage the file");
	bind(dir.path(), "billing", Some(AccountId::new()));
	assert_eq!(
		std::fs::read_to_string(&path).expect("read"),
		"not json",
		"the file that cannot be used is left as it is"
	);
}

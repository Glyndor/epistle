use super::*;

fn account_with_id(dir: &std::path::Path, id: AccountId) {
	let root = dir.join("accounts").join("alice");
	std::fs::create_dir_all(root.join("new")).expect("inbox");
	std::fs::write(root.join("account.id"), format!("{id}\n")).expect("marker");
}

fn root(dir: &std::path::Path) -> PathBuf {
	dir.join("accounts").join("alice")
}

#[test]
fn the_identifier_is_written_in_a_file_of_its_own_and_the_acl_keeps_its_shape() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	account_with_id(dir.path(), id);
	set(dir.path(), "alice", "INBOX", "bob", "lr").expect("set");
	assert_eq!(
		std::fs::read_to_string(root(dir.path()).join(".acl")).expect("acl"),
		"bob lr\n"
	);
	assert_eq!(
		std::fs::read_to_string(root(dir.path()).join(".acl.account-id")).expect("id"),
		format!("{id}\n")
	);
	assert_eq!(rights_of(dir.path(), "alice", "INBOX", "bob"), "lr");
}

#[test]
fn an_acl_with_no_identifier_file_reads_as_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	account_with_id(dir.path(), AccountId::new());
	std::fs::write(root(dir.path()).join(".acl"), "bob lrs\n").expect("acl");
	assert_eq!(rights_of(dir.path(), "alice", "INBOX", "bob"), "lrs");
}

#[test]
fn an_account_with_no_identifier_writes_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(root(dir.path()).join("new")).expect("inbox");
	set(dir.path(), "alice", "INBOX", "bob", "lr").expect("set");
	assert!(!root(dir.path()).join(".acl.account-id").exists());
}

#[test]
fn a_name_that_changed_owner_does_not_inherit_the_acl() {
	let dir = tempfile::tempdir().expect("tempdir");
	account_with_id(dir.path(), AccountId::new());
	set(dir.path(), "alice", "INBOX", "bob", "lrswi").expect("set");
	// The directory now belongs to an account with another identifier.
	let next = AccountId::new();
	account_with_id(dir.path(), next);
	assert!(get(dir.path(), "alice", "INBOX").is_empty());
	assert_eq!(rights_of(dir.path(), "alice", "INBOX", "bob"), "");
	// The next change starts from nothing and names the new owner.
	set(dir.path(), "alice", "INBOX", "carol", "lr").expect("set");
	assert_eq!(
		get(dir.path(), "alice", "INBOX"),
		vec![("carol".to_string(), "lr".to_string())]
	);
	assert_eq!(
		std::fs::read_to_string(root(dir.path()).join(".acl.account-id")).expect("id"),
		format!("{next}\n")
	);
}

#[test]
fn removing_the_last_entry_removes_the_identifier_file_too() {
	let dir = tempfile::tempdir().expect("tempdir");
	account_with_id(dir.path(), AccountId::new());
	set(dir.path(), "alice", "INBOX", "bob", "lr").expect("set");
	delete(dir.path(), "alice", "INBOX", "bob").expect("delete");
	assert!(!root(dir.path()).join(".acl").exists());
	assert!(!root(dir.path()).join(".acl.account-id").exists());
}

#[test]
fn an_acl_whose_owner_cannot_be_recorded_is_not_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	account_with_id(dir.path(), AccountId::new());
	// A directory where the identifier file belongs makes recording it fail.
	std::fs::create_dir(root(dir.path()).join(".acl.account-id")).expect("blocker");
	assert!(set(dir.path(), "alice", "INBOX", "bob", "lr").is_err());
	assert!(!root(dir.path()).join(".acl").exists());
}

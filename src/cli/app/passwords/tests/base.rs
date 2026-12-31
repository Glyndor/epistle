//! Tests for the `epistle app-password` commands.

use crate::cli::app::passwords::tests::*;
use crate::directory_store::AppPasswordStore;

fn config(data_dir: &std::path::Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	toml::from_str(&toml).expect("config parses")
}

/// Lay down a dynamic account row in `<data_dir>/accounts.toml` so the
/// `create` command's "account must exist" check passes. The password
/// hash is a placeholder; the test path does not authenticate.
fn seed_dynamic_account(data_dir: &std::path::Path, name: &str, address: &str) {
	let path = data_dir.join("accounts.toml");
	std::fs::write(
		&path,
		format!(
			"[[accounts]]\nname = \"{name}\"\naddresses = [\"{address}\"]\npassword_hash = \"stub\"\n"
		),
	)
	.expect("write accounts.toml");
}

#[test]
fn create_list_revoke_roundtrip() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());

	// Create prints the secret once.
	let mut out = Vec::new();
	assert_eq!(
		create(
			&config, "alice", "phone", None, None, None, None, None, false, &mut out
		),
		ExitCode::SUCCESS
	);
	let created = String::from_utf8(out).expect("utf8");
	assert!(created.contains("secret (shown once):"));

	// The store now holds one entry.
	assert_eq!(
		AppPasswordStore::open(dir.path())
			.expect("open")
			.for_account("alice")
			.len(),
		1
	);

	// List shows the label but not the secret.
	let mut out = Vec::new();
	assert_eq!(list(&config, None, false, &mut out), ExitCode::SUCCESS);
	let listed = String::from_utf8(out).expect("utf8");
	assert!(listed.contains("alice"));
	assert!(listed.contains("phone"));
	assert!(!listed.contains("secret"));

	// Revoke removes it.
	let mut out = Vec::new();
	assert_eq!(
		revoke(&config, "alice", "phone", true, false, &mut out),
		ExitCode::SUCCESS
	);
	assert_eq!(
		AppPasswordStore::open(dir.path())
			.expect("open")
			.for_account("alice")
			.len(),
		0
	);
}

#[test]
fn create_with_expiry_and_cidr_is_stored() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());
	let mut out = Vec::new();
	assert_eq!(
		create(
			&config,
			"alice",
			"phone",
			Some(9999),
			Some("203.0.113.0/24".to_string()),
			None,
			None,
			None,
			false,
			&mut out,
		),
		ExitCode::SUCCESS
	);
	let store = AppPasswordStore::open(dir.path()).expect("open");
	let entry = &store.for_account("alice")[0];
	assert_eq!(entry.expires_at, Some(9999));
	assert_eq!(entry.ip_cidr.as_deref(), Some("203.0.113.0/24"));
}

#[test]
fn create_rejects_bad_cidr() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());
	let mut out = Vec::new();
	assert_eq!(
		create(
			&config,
			"alice",
			"phone",
			None,
			Some("not-a-cidr".to_string()),
			None,
			None,
			None,
			false,
			&mut out,
		),
		ExitCode::from(2)
	);
}

#[test]
fn revoke_missing_label_fails() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());
	let mut out = Vec::new();
	assert_eq!(
		revoke(&config, "alice", "absent", true, false, &mut out),
		ExitCode::from(2)
	);
}

#[test]
fn create_refuses_unknown_account_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = config(dir.path());
	let mut out = Vec::new();
	let exit = create(
		&config, "ghost", "phone", None, None, None, None, None, false, &mut out,
	);
	assert_eq!(exit, ExitCode::from(2), "unknown account must be refused");
	// The store has no row, so no orphan credential is left behind:
	// the check ran before any persistence.
	let store_path = dir.path().join("app_passwords.toml");
	assert!(
		!store_path.exists(),
		"store file must not appear on the refusal path"
	);
}

#[test]
fn create_refuses_static_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let toml = format!(
		"hostname = \"mail.example.org\"\n\
		 data_dir = \"{}\"\n\
		 \n\
		 [[accounts]]\n\
		 name = \"alice\"\n\
		 addresses = [\"alice@example.org\"]\n\
		 password_hash = \"stub\"\n",
		dir.path().display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let exit = create(
		&config, "alice", "phone", None, None, None, None, None, false, &mut out,
	);
	assert_eq!(
		exit,
		ExitCode::from(3),
		"static account must be refused by policy"
	);
	assert!(!dir.path().join("app_passwords.toml").exists());
}

#[test]
fn a_class_is_bound_to_the_new_credential_not_to_its_label() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());
	let created = create(
		&config,
		"alice",
		"notices",
		None,
		None,
		None,
		Some(crate::evidence::MailClass::Transactional),
		None,
		false,
		&mut Vec::new(),
	);
	assert_eq!(created, ExitCode::SUCCESS);
	let store = AppPasswordStore::open(dir.path()).expect("store");
	let hash = store.for_account("alice")[0].hash.clone();
	let bindings = crate::evidence::bindings::BindingSet::open(dir.path()).expect("bindings");
	assert_eq!(
		bindings.credential(&crate::evidence::bindings::app_password_key(&hash)),
		Some(crate::evidence::MailClass::Transactional)
	);
}

#[test]
fn a_class_follows_an_app_password_rotated_to_its_new_hash() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());
	let created = create(
		&config,
		"alice",
		"notices",
		None,
		None,
		None,
		Some(crate::evidence::MailClass::Transactional),
		None,
		false,
		&mut Vec::new(),
	);
	assert_eq!(created, ExitCode::SUCCESS);
	let before = AppPasswordStore::open(dir.path())
		.expect("store")
		.for_account("alice")[0]
		.hash
		.clone();
	let rotated = crate::cli::app::passwords::rotate(
		&config,
		("alice", "notices"),
		(true, false),
		false,
		&mut Vec::new(),
	);
	assert_eq!(rotated, ExitCode::SUCCESS);
	let after = AppPasswordStore::open(dir.path())
		.expect("store")
		.for_account("alice")[0]
		.hash
		.clone();
	assert_ne!(after, before);
	let credentials = crate::evidence::bindings::load(dir.path())
		.expect("bindings")
		.credentials;
	assert_eq!(
		credentials.get(&crate::evidence::bindings::app_password_key(&after)),
		Some(&crate::evidence::MailClass::Transactional),
		"the class did not follow the app password to its new hash"
	);
	assert!(
		!credentials.contains_key(&crate::evidence::bindings::app_password_key(&before)),
		"the binding of the old hash was kept"
	);
}

#[test]
fn a_failed_rotation_leaves_no_class_bound_to_a_hash_that_was_not_stored() {
	let dir = tempfile::tempdir().expect("tempdir");
	seed_dynamic_account(dir.path(), "alice", "alice@example.org");
	let config = config(dir.path());
	let created = create(
		&config,
		"alice",
		"notices",
		None,
		None,
		None,
		Some(crate::evidence::MailClass::Transactional),
		None,
		false,
		&mut Vec::new(),
	);
	assert_eq!(created, ExitCode::SUCCESS);
	let before = AppPasswordStore::open(dir.path())
		.expect("store")
		.for_account("alice")[0]
		.hash
		.clone();
	// The store writes under a lock file beside it. A directory in the lock's
	// place makes the store's write fail after the new binding was written.
	let lock = dir.path().join(".app_passwords.toml.lock");
	std::fs::remove_file(&lock).expect("the lock file of the create");
	std::fs::create_dir(&lock).expect("a directory in the lock's place");
	let rotated = crate::cli::app::passwords::rotate(
		&config,
		("alice", "notices"),
		(true, false),
		false,
		&mut Vec::new(),
	);
	assert_ne!(rotated, ExitCode::SUCCESS);
	let credentials = crate::evidence::bindings::load(dir.path())
		.expect("bindings")
		.credentials;
	assert_eq!(
		credentials.len(),
		1,
		"a binding was left for a hash that was never stored"
	);
	assert_eq!(
		credentials.get(&crate::evidence::bindings::app_password_key(&before)),
		Some(&crate::evidence::MailClass::Transactional),
		"the class of the stored credential was dropped"
	);
}

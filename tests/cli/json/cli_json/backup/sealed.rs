//! Encrypted archives through the binary: `keygen`, `create`, `verify` and
//! `restore`.

use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};

use crate::harness::{Env, env, epistle, json};

/// A server holding one file, and the paths of a new key pair for it.
fn keyed() -> (Env, String, String, String) {
	let env = env("");
	// A recipient in a directory its group can write is refused, and a umask
	// of 0002 would make this one such a directory.
	std::fs::set_permissions(env.dir.path(), std::fs::Permissions::from_mode(0o700))
		.expect("chmod");
	std::fs::write(env.data_dir().join("file"), b"x").expect("seed");
	let identity = env.dir.path().join("key").display().to_string();
	let recipient = format!("{identity}.pub");
	let keygen = epistle(&["backup", "keygen", "--out", &identity], b"");
	assert!(keygen.status.success(), "keygen failed");
	let said = [keygen.stdout, keygen.stderr].concat();
	(
		env,
		identity,
		recipient,
		String::from_utf8(said).expect("utf8"),
	)
}

fn sealed(env: &Env, recipient: &str) -> Vec<u8> {
	let backup = epistle(
		&[
			"backup",
			"--config",
			&env.config,
			"create",
			"--encrypt-to",
			recipient,
		],
		b"",
	);
	assert!(backup.status.success(), "backup failed");
	backup.stdout
}

#[test]
fn keygen_does_not_print_the_identity() {
	let (_env, identity, _, said) = keyed();
	let text = std::fs::read_to_string(&identity).expect("identity");
	let key = text.lines().last().expect("key line");
	assert!(!said.contains(key));
	assert!(said.contains(&identity), "{said}");
}

#[test]
fn create_with_a_recipient_writes_a_sealed_archive_that_verify_opens() {
	let (env, identity, recipient, _) = keyed();
	let archive = sealed(&env, &recipient);
	assert!(archive.starts_with(b"EPSTLBK1"));
	let verified = epistle(
		&["backup", "verify", "--identity", &identity, "--json"],
		&archive,
	);
	let (code, value): (i32, Value) = json(&verified);
	assert_eq!(code, 0);
	assert_eq!(
		value,
		json!({ "encrypted": true, "entries": 1, "database": false })
	);
}

#[test]
fn a_sealed_archive_without_an_identity_changes_nothing() {
	let (env, _, recipient, _) = keyed();
	let archive = sealed(&env, &recipient);
	std::fs::write(env.data_dir().join("file"), b"kept").expect("write");
	let restore = epistle(
		&["restore", "--config", &env.config, "--yes", "--force"],
		&archive,
	);
	assert!(!restore.status.success());
	let stderr = String::from_utf8_lossy(&restore.stderr);
	assert!(stderr.contains("pass --identity <FILE>"), "{stderr}");
	assert_eq!(
		std::fs::read(env.data_dir().join("file")).expect("read"),
		b"kept"
	);
}

#[test]
fn a_plain_archive_restores_with_an_identity_given() {
	let (env, identity, _, _) = keyed();
	let backup = epistle(&["backup", "--config", &env.config], b"");
	assert!(backup.status.success(), "backup failed");
	std::fs::write(env.data_dir().join("file"), b"changed").expect("write");
	let restore = epistle(
		&[
			"restore",
			"--config",
			&env.config,
			"--yes",
			"--force",
			"--identity",
			&identity,
		],
		&backup.stdout,
	);
	let stderr = String::from_utf8_lossy(&restore.stderr);
	assert!(restore.status.success(), "{stderr}");
	assert_eq!(
		std::fs::read(env.data_dir().join("file")).expect("read"),
		b"x"
	);
}

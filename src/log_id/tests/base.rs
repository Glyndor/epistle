use std::path::Path;

use super::{Pseudonymizer, account};
use crate::directory_store::AccountId;

fn is_pseudonym(text: &str) -> bool {
	text.strip_prefix("acct-").is_some_and(|rest| {
		rest.len() == 12
			&& rest
				.chars()
				.all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
	})
}

#[test]
fn pseudonym_has_the_documented_shape() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let id = pseudonymizer.account("alice");
	assert!(is_pseudonym(&id), "pseudonym does not match acct-<12 hex>");
	assert!(!id.contains("alice"), "pseudonym must not contain the name");
}

#[test]
fn pseudonym_is_stable_for_a_name_and_differs_between_names() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	assert_eq!(
		pseudonymizer.account("alice"),
		pseudonymizer.account("alice")
	);
	assert_ne!(pseudonymizer.account("alice"), pseudonymizer.account("bob"));
}

#[test]
fn pseudonym_differs_between_keys() {
	let first = Pseudonymizer::with_key([1u8; 32]);
	let second = Pseudonymizer::with_key([2u8; 32]);
	assert_ne!(first.account("alice"), second.account("alice"));
}

#[test]
fn pseudonym_matches_an_independent_hmac() {
	let key = [9u8; 32];
	let tag = ring::hmac::sign(
		&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key),
		b"alice",
	);
	let expected: String = tag.as_ref()[..6]
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	assert_eq!(
		Pseudonymizer::with_key(key).account("alice"),
		format!("acct-{expected}")
	);
}

#[test]
fn open_creates_an_owner_only_key_and_reuses_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = Pseudonymizer::open(dir.path()).expect("create key");
	let key_path = dir.path().join("log-pseudonym.key");
	assert_eq!(std::fs::read(&key_path).expect("key file").len(), 32);
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		let mode = std::fs::metadata(&key_path)
			.expect("stat")
			.permissions()
			.mode();
		assert_eq!(mode & 0o777, 0o600, "key file must be owner-only");
	}
	let second = Pseudonymizer::open(dir.path()).expect("reload key");
	assert_eq!(first.account("alice"), second.account("alice"));
	let other = tempfile::tempdir().expect("tempdir");
	let elsewhere = Pseudonymizer::open(other.path()).expect("second key");
	assert_ne!(first.account("alice"), elsewhere.account("alice"));
}

#[test]
fn path_replaces_only_the_account_component() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let id = pseudonymizer.account("alice");
	let shown = pseudonymizer.path(Path::new("/var/lib/epistle/accounts/alice/new/x.eml"));
	assert_eq!(shown, format!("/var/lib/epistle/accounts/{id}/new/x.eml"));
	let unrelated = pseudonymizer.path(Path::new("/var/lib/epistle/queue/x.eml"));
	assert_eq!(unrelated, "/var/lib/epistle/queue/x.eml");
}

#[test]
fn process_pseudonym_is_stable_and_hides_the_name() {
	// A name no other test binds to an identifier: the table of identifiers of
	// the process is shared, and a bound name shows the other form.
	let id = account("process-pseudonym-test-name");
	assert_eq!(id, account("process-pseudonym-test-name"));
	assert!(
		is_pseudonym(&id),
		"process pseudonym does not match acct-<12 hex>"
	);
}

#[test]
fn a_key_that_is_not_there_is_made_only_on_request() {
	let dir = tempfile::tempdir().expect("tempdir");
	let pseudonymizer = Pseudonymizer::without_key(dir.path());
	let _ = pseudonymizer.account("alice");
	let file = dir.path().join("log-pseudonym.key");
	assert!(!file.exists(), "computing a pseudonym wrote the key");
	pseudonymizer.create().expect("create the key");
	let kept = Pseudonymizer::open(dir.path()).expect("the created key");
	assert_eq!(pseudonymizer.account("alice"), kept.account("alice"));
}

#[test]
fn path_hides_every_child_of_accounts_and_of_by_id() {
	let pseudonymizer = Pseudonymizer::with_key([7u8; 32]);
	let dir = tempfile::tempdir().expect("tempdir");
	let by_id = dir.path().join("accounts/by-id");
	std::fs::create_dir_all(&by_id).expect("folders");
	std::fs::write(by_id.join(".by-id"), "").expect("mark");
	let id = pseudonymizer.account("alice");
	let shown = pseudonymizer.path(&by_id.join("alice/new"));
	assert!(
		shown.ends_with(&format!("accounts/by-id/{id}/new")),
		"{shown}"
	);
	let last = pseudonymizer.path(&by_id.join("alice"));
	assert!(last.ends_with(&format!("accounts/by-id/{id}")), "{last}");
}

/// The lock the key is read and created under.
fn key_lock(data_dir: &Path) -> crate::storage::lock::FileLock {
	crate::storage::lock::FileLock::acquire(&data_dir.join(".log-pseudonym.key.lock"))
		.expect("lock")
}

#[test]
fn the_key_is_read_and_created_under_its_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let held = key_lock(dir.path());
	let pseudonymizer = Pseudonymizer::without_key(dir.path());
	let waited = pseudonymizer.create().expect_err("created past the lock");
	assert_eq!(waited.kind(), std::io::ErrorKind::TimedOut);
	assert!(!dir.path().join("log-pseudonym.key").exists());
	drop(held);
	pseudonymizer.create().expect("create the key");
	let held = key_lock(dir.path());
	let waited = Pseudonymizer::open(dir.path())
		.err()
		.expect("read past the lock");
	assert_eq!(waited.kind(), std::io::ErrorKind::TimedOut);
	drop(held);
}

#[test]
fn commands_that_create_the_key_at_once_end_with_the_same_one() {
	for _ in 0..8 {
		let dir = tempfile::tempdir().expect("tempdir");
		let start = std::sync::Barrier::new(8);
		let shown: Vec<String> = std::thread::scope(|scope| {
			let commands: Vec<_> = (0..8)
				.map(|_| {
					scope.spawn(|| {
						let pseudonymizer = Pseudonymizer::without_key(dir.path());
						start.wait();
						pseudonymizer.create().expect("create the key");
						pseudonymizer.account("alice")
					})
				})
				.collect();
			commands
				.into_iter()
				.map(|command| command.join().expect("joined"))
				.collect()
		});
		assert!(shown.iter().all(|one| *one == shown[0]), "{shown:?}");
	}
}

#[test]
fn a_command_that_cannot_lock_the_key_goes_on_without_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let kept = Pseudonymizer::open(dir.path()).expect("create key");
	let held = key_lock(dir.path());
	let command = Pseudonymizer::for_command(dir.path()).expect("the command goes on");
	assert_ne!(command.account("alice"), kept.account("alice"));
	drop(held);
	command.create().expect("the key, once it is free");
	assert_eq!(command.account("alice"), kept.account("alice"));
}

#[test]
fn a_command_that_cannot_read_the_key_in_time_names_no_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let kept = Pseudonymizer::open(dir.path()).expect("create key");
	let held = key_lock(dir.path());
	let command = Pseudonymizer::for_command(dir.path()).expect("the command goes on");
	command.create().expect_err("read past the lock");
	let id = AccountId::new();
	assert_eq!(command.account("alice"), "unavailable");
	assert_eq!(command.of(&id), "unavailable");
	drop(held);
	command.create().expect("the key, once it is free");
	assert_eq!(command.of(&id), kept.of(&id));
}

#[test]
fn a_key_that_cannot_be_opened_names_no_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	Pseudonymizer::open(dir.path()).expect("create key");
	let lock = dir.path().join(".log-pseudonym.key.lock");
	std::fs::remove_file(&lock).expect("remove the lock");
	std::fs::create_dir(&lock).expect("a directory in its place");
	let (command, opened) = Pseudonymizer::for_command_or_unreadable(dir.path());
	opened.expect_err("opened past a lock that cannot be");
	assert_eq!(command.account("alice"), "unavailable");
	assert_eq!(command.of(&AccountId::new()), "unavailable");
}

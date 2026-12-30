//! A credential file that cannot be parsed is refused without its contents:
//! the parser's message quotes the line it failed on, and that line holds a
//! secret's hash.

use super::*;

const MARK: &str = "hash-marker-7f3a";

/// A line the parser cannot read: the string is never closed.
fn broken() -> String {
	format!("[accounts.alice]\npasswords = [{{ label = \"phone\", hash = \"$argon2id${MARK}\n")
}

#[test]
fn an_unparsable_app_password_file_is_refused_without_its_contents() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("app_passwords.toml"), broken()).expect("write");
	let Err(error) = AppPasswordStore::open(dir.path()) else {
		panic!("an unparsable file is refused");
	};
	assert!(!error.to_string().contains(MARK), "{error}");
}

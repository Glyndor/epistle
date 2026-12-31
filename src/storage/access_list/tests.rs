use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{grant_a_user, refuse};

/// A private file that holds `text`, with a list on it. `None` where lists
/// are not supported.
fn listed(dir: &tempfile::TempDir, name: &str, text: &str) -> Option<PathBuf> {
	let path = dir.path().join(name);
	std::fs::write(&path, text).expect("write");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
	grant_a_user(&path).then_some(path)
}

#[test]
fn a_file_with_a_list_is_refused_and_one_without_is_not() {
	let dir = tempfile::tempdir().expect("tempdir");
	let plain = dir.path().join("plain");
	std::fs::write(&plain, "x").expect("write");
	refuse(&plain).expect("no list");
	refuse(&dir.path().join("absent")).expect("no file");
	let Some(path) = listed(&dir, "listed", "x") else {
		return;
	};
	let error = refuse(&path).expect_err("a list");
	assert!(error.to_string().contains("setfacl -b"), "{error}");
}

#[test]
fn a_list_that_cannot_be_asked_for_is_not_taken_as_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	let plain = dir.path().join("plain");
	std::fs::write(&plain, "x").expect("write");

	let error = refuse(&plain.join("under-a-file")).expect_err("unknown");

	assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR), "{error}");
}

#[test]
fn the_default_list_refusal_names_the_directory_and_the_file_and_a_remedy() {
	let message =
		super::default_list(Path::new("/srv/tokens"), Path::new("/srv/tokens/dns")).to_string();

	assert!(
		message.starts_with("/srv/tokens has a default access list"),
		"{message}"
	);
	assert!(message.contains("/srv/tokens/dns"), "{message}");
	assert!(message.contains("`setfacl -k /srv/tokens`"), "{message}");
}

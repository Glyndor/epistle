//! `restore` of an encrypted archive that cannot be read leaves the server as
//! it was.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::dispatch_restore;
use crate::cli::backup;
use crate::cli::prompt::script::scripted;
use crate::config::Config;

/// A temporary directory for the keys, private to its owner: the recipient
/// guard refuses a key that a group or others can write, and the umask of
/// some machines makes a fresh directory group-writable.
fn key_dir() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("mode");
	dir
}

fn key_pair(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
	let identity = dir.join(name);
	let mut out = Vec::new();
	assert_eq!(
		backup::keygen(&identity, false, &mut out),
		ExitCode::SUCCESS
	);
	(identity, dir.join(format!("{name}.pub")))
}

/// Bytes that do not compress, so the archive spans several chunks.
fn noise(len: usize) -> Vec<u8> {
	let mut state = 0x9e37_79b9_7f4a_7c15_u64;
	(0..len)
		.map(|_| {
			state ^= state << 13;
			state ^= state >> 7;
			state ^= state << 17;
			(state >> 24) as u8
		})
		.collect()
}

fn config_text(data: &Path) -> String {
	format!("hostname = \"mail.example.org\"\ndata_dir = {data:?}\ndomains = [\"example.org\"]\n")
}

/// An encrypted archive of one message of three chunks.
fn sealed_archive(root: &Path, recipient: &Path, body: &[u8]) -> Vec<u8> {
	let data = root.join("source");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("mkdir");
	std::fs::write(data.join("accounts/alice/new/m1.eml"), body).expect("seed");
	let config: Config = toml::from_str(&config_text(&data)).expect("config");
	let (mut out, mut warnings) = (Vec::new(), Vec::new());
	let code = backup::run_to(&config, Some(recipient), &mut out, &mut warnings);
	assert_eq!(
		code,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&warnings)
	);
	out
}

/// Every file under `dir` with its contents.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
	let mut found = BTreeMap::new();
	let mut pending = vec![dir.to_path_buf()];
	while let Some(next) = pending.pop() {
		for entry in std::fs::read_dir(next).expect("read dir") {
			let path = entry.expect("entry").path();
			if path.is_dir() {
				pending.push(path);
			} else {
				let body = std::fs::read(&path).expect("read");
				found.insert(path, body);
			}
		}
	}
	found
}

/// A server that holds mail, and the configuration file naming it.
fn server(root: &Path) -> (PathBuf, PathBuf) {
	let data = root.canonicalize().expect("canonical").join("server");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("mkdir");
	std::fs::write(data.join("accounts/alice/new/m1.eml"), b"kept").expect("seed");
	let config = root.join("mail.toml");
	std::fs::write(&config, config_text(&data)).expect("write config");
	std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("mode");
	(config, data)
}

fn restore(config: &Path, identity: &Path, archive: &[u8]) -> ExitCode {
	scripted(false, None, archive, || {
		dispatch_restore(
			config.to_path_buf(),
			(true, false, true),
			None,
			false,
			Some(identity.to_path_buf()),
		)
	})
	.value
}

#[test]
fn the_wrong_identity_changes_nothing() {
	let dir = key_dir();
	let (identity, recipient) = key_pair(dir.path(), "key");
	let (other, _) = key_pair(dir.path(), "other");
	let archive = sealed_archive(dir.path(), &recipient, b"from the archive");
	let (config, data) = server(dir.path());
	let before = files(&data);
	assert_eq!(restore(&config, &other, &archive), ExitCode::FAILURE);
	assert_eq!(files(&data), before);
	// The same restore goes through with its own identity: the key was the refusal.
	assert_eq!(restore(&config, &identity, &archive), ExitCode::SUCCESS);
}

#[test]
fn a_damaged_last_chunk_leaves_the_server_as_it_was() {
	let dir = key_dir();
	let (identity, recipient) = key_pair(dir.path(), "key");
	let body = noise(3 << 20);
	let archive = sealed_archive(dir.path(), &recipient, &body);
	assert!(archive.len() > 3 << 20, "fewer than three chunks");
	let (config, data) = server(dir.path());
	let before = files(&data);

	let mut damaged = archive.clone();
	*damaged.last_mut().expect("bytes") ^= 1;
	assert_eq!(restore(&config, &identity, &damaged), ExitCode::FAILURE);
	assert!(files(&data) == before, "the server changed");

	assert_eq!(restore(&config, &identity, &archive), ExitCode::SUCCESS);
	assert!(
		std::fs::read(data.join("accounts/alice/new/m1.eml")).expect("read") == body,
		"the intact archive did not restore"
	);
}

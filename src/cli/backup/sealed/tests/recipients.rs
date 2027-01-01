//! Which recipient an archive is made for, and what a key file may be.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::super::keys::{FINGERPRINT_LEN, create_file, remove_created};
use super::*;
use crate::config::Config;
use std::os::unix::fs::PermissionsExt;

fn key_dir() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("mode");
	dir
}

fn config(root: &Path, recipient: &Path) -> Config {
	let data = root.join("data");
	std::fs::create_dir_all(&data).expect("mkdir");
	std::fs::write(data.join("file"), b"x").expect("seed");
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {data:?}\n[backup]\nencrypt_to = {recipient:?}\n"
	))
	.expect("config")
}

fn run(config: &Config, encrypt_to: Option<&Path>) -> (ExitCode, Vec<u8>) {
	let (mut out, mut warnings) = (Vec::new(), Vec::new());
	let exit = crate::cli::backup::run_to(config, encrypt_to, &mut out, &mut warnings);
	(exit, out)
}

#[test]
fn the_flag_wins_over_the_setting() {
	let dir = key_dir();
	let (first, first_recipient) = pair(dir.path(), "first");
	let (second, second_recipient) = pair(dir.path(), "second");
	let config = config(dir.path(), &first_recipient);
	let (exit, sealed) = run(&config, Some(&second_recipient));
	assert_eq!(exit, ExitCode::SUCCESS);
	unseal(&sealed, &second).expect("the recipient of the flag");
	let error = unseal(&sealed, &first)
		.expect_err("the recipient of the setting")
		.to_string();
	for recipient in [&first_recipient, &second_recipient] {
		let fingerprint: String = Recipient::load(recipient)
			.expect("recipient")
			.fingerprint()
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect();
		assert!(error.contains(&fingerprint), "{error}");
	}
}

#[test]
fn a_setting_that_cannot_be_read_does_not_stop_the_flag() {
	let dir = key_dir();
	let (identity, recipient) = pair(dir.path(), "key");
	let config = config(dir.path(), Path::new("/nonexistent.pub"));
	let (exit, sealed) = run(&config, Some(&recipient));
	assert_eq!(exit, ExitCode::SUCCESS);
	unseal(&sealed, &identity).expect("sealed for the flag");
}

#[test]
fn a_low_order_x25519_half_writes_no_archive() {
	let dir = key_dir();
	let (_, recipient) = pair(dir.path(), "key");
	let text = std::fs::read_to_string(&recipient).expect("read");
	let mut lines = text.lines();
	let label = lines.next().expect("label");
	let mut bytes = STANDARD.decode(lines.next().expect("key")).expect("base64");
	bytes[..32].fill(0);
	std::fs::write(&recipient, format!("{label}\n{}\n", STANDARD.encode(bytes))).expect("write");
	let config = config(dir.path(), &recipient);
	let (exit, out) = run(&config, None);
	assert_eq!(exit, ExitCode::FAILURE);
	// The magic and the fingerprint are out before the key is wrapped; no
	// wrapped key and no chunk follows them.
	assert_eq!(out.len(), MAGIC.len() + FINGERPRINT_LEN);
}

#[test]
fn an_identity_is_read_up_to_its_limit() {
	let dir = key_dir();
	let (identity, _) = pair(dir.path(), "key");
	let text = std::fs::read_to_string(&identity).expect("read");
	// The base64 of the 3616 bytes of an identity, and 4096 to spare.
	let limit = 8920;
	for (size, accepted) in [(limit, true), (limit + 1, false)] {
		let comment = "x".repeat(size - text.len() - 2);
		std::fs::write(&identity, format!("{text}#{comment}\n")).expect("write");
		match Identity::load(&identity) {
			Ok(_) => assert!(accepted, "{size} bytes"),
			Err(error) => {
				assert!(!accepted, "{size} bytes: {error}");
				assert!(error.contains("not a backup identity"), "{error}");
			}
		}
	}
}

#[test]
fn a_pipe_is_not_waited_on_nor_read_as_a_key() {
	let dir = key_dir();
	let pipe = dir.path().join("pipe");
	let made = std::process::Command::new("mkfifo")
		.args(["-m", "600"])
		.arg(&pipe)
		.status()
		.expect("mkfifo");
	assert!(made.success());
	let error = Recipient::load(&pipe).err().expect("a pipe");
	assert!(error.contains("not a backup recipient"), "{error}");
	let error = Identity::load(&pipe).err().expect("a pipe");
	assert!(error.contains("not a backup identity"), "{error}");
}

#[test]
fn only_the_file_that_was_created_is_removed() {
	let dir = key_dir();
	let path = dir.path().join("key.pub");
	let created = create_file(&path, b"ours", 0o644).expect("create");
	std::fs::rename(&path, dir.path().join("moved")).expect("rename");
	std::fs::write(&path, b"theirs").expect("write");
	remove_created(&path, &created);
	assert_eq!(std::fs::read(&path).expect("read"), b"theirs");
	std::fs::rename(dir.path().join("moved"), &path).expect("rename");
	remove_created(&path, &created);
	assert!(!path.exists());
}

#[test]
fn of_two_keygens_at_once_one_pair_survives() {
	for _ in 0..8 {
		let dir = key_dir();
		let identity = dir.path().join("key");
		let start = std::sync::Barrier::new(2);
		let exits: Vec<ExitCode> = std::thread::scope(|scope| {
			let runs: Vec<_> = (0..2)
				.map(|_| {
					scope.spawn(|| {
						start.wait();
						keygen(&identity, false, &mut Vec::new())
					})
				})
				.collect();
			runs.into_iter()
				.map(|run| run.join().expect("thread"))
				.collect()
		});
		assert_eq!(
			exits
				.iter()
				.filter(|exit| **exit == ExitCode::SUCCESS)
				.count(),
			1
		);
		let sealed = seal(b"plain", &dir.path().join("key.pub"));
		assert_eq!(
			unseal(&sealed, &identity).expect("a matching pair"),
			b"plain"
		);
	}
}

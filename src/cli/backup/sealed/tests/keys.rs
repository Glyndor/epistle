use std::os::unix::fs::PermissionsExt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::super::keys::{KEY_LEN, WrapInputs};
use super::*;

fn mode(path: &Path) -> u32 {
	std::fs::metadata(path)
		.expect("metadata")
		.permissions()
		.mode()
		& 0o777
}

#[test]
fn keygen_writes_a_private_identity_and_a_public_recipient() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	assert_eq!(mode(&identity), 0o600);
	assert_eq!(mode(&recipient), 0o644);
	Identity::load(&identity).expect("identity");
	Recipient::load(&recipient).expect("recipient");
}

#[test]
fn keygen_refuses_an_existing_file_of_either_half() {
	let dir = tempfile::tempdir().expect("tempdir");
	for taken in ["key", "key.pub"] {
		let path = dir.path().join(taken);
		std::fs::write(&path, b"kept").expect("write");
		let mut out = Vec::new();
		assert_eq!(
			keygen(&dir.path().join("key"), false, &mut out),
			ExitCode::FAILURE
		);
		assert_eq!(std::fs::read(&path).expect("read"), b"kept");
		std::fs::remove_file(&path).expect("remove");
		assert_eq!(std::fs::read_dir(dir.path()).expect("dir").count(), 0);
	}
}

#[test]
fn one_half_is_not_taken_for_the_other() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let error = Recipient::load(&identity).err().expect("an identity");
	assert!(error.contains("not a backup recipient"), "{error}");
	std::fs::set_permissions(&recipient, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let error = Identity::load(&recipient).err().expect("a recipient");
	assert!(error.contains("not a backup identity"), "{error}");
}

#[test]
fn an_identity_others_can_read_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, _) = pair(dir.path(), "key");
	std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o640)).expect("chmod");
	let error = Identity::load(&identity).err().expect("group readable");
	assert!(error.contains("chmod 600"), "{error}");
}

#[test]
fn a_file_or_a_link_in_the_way_is_never_written_over() {
	use super::super::keys::create_file;

	let dir = tempfile::tempdir().expect("tempdir");
	let taken = dir.path().join("taken");
	std::fs::write(&taken, b"kept").expect("write");
	let target = dir.path().join("target");
	let link = dir.path().join("link");
	std::os::unix::fs::symlink(&target, &link).expect("symlink");
	for path in [&taken, &link] {
		let error = create_file(path, b"new", 0o600).expect_err("in the way");
		assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
	}
	assert_eq!(std::fs::read(&taken).expect("read"), b"kept");
	assert!(!target.exists(), "the link was followed");
}

#[test]
fn a_key_file_is_read_up_to_its_limit() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let text = std::fs::read_to_string(&recipient).expect("read");
	// The base64 of the 1216 bytes of a recipient, and 4096 to spare.
	let limit = 1624 + 4096;
	for (size, accepted) in [(limit, true), (limit + 1, false)] {
		let comment = "x".repeat(size - text.len() - 2);
		std::fs::write(&recipient, format!("{text}#{comment}\n")).expect("write");
		assert_eq!(
			Recipient::load(&recipient).is_ok(),
			accepted,
			"{size} bytes"
		);
	}
}

#[test]
fn what_is_not_a_regular_file_is_not_read_as_a_key() {
	let error = Recipient::load(Path::new("/dev/zero"))
		.err()
		.expect("a device");
	assert!(error.contains("not a backup recipient"), "{error}");
}

#[test]
fn keygen_says_only_the_paths_and_the_fingerprint() {
	let dir = tempfile::tempdir().expect("tempdir");
	for (name, json) in [("plain", false), ("json", true)] {
		let identity = dir.path().join(name);
		let mut out = Vec::new();
		assert_eq!(keygen(&identity, json, &mut out), ExitCode::SUCCESS);
		let out = String::from_utf8(out).expect("text");
		let recipient = dir.path().join(format!("{name}.pub"));
		for file in [&identity, &recipient] {
			assert!(out.contains(&file.display().to_string()), "{out}");
			let written = std::fs::read_to_string(file).expect("key file");
			let key = written.lines().nth(1).expect("the key line");
			assert!(!out.contains(&key[..16]), "key bytes in the output");
		}
		let fingerprint: String = Recipient::load(&recipient)
			.expect("recipient")
			.fingerprint()
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect();
		assert!(out.contains(&fingerprint), "{out}");
	}
}

#[test]
fn a_key_file_with_a_second_key_line_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	for path in [&identity, &recipient] {
		let mut written = std::fs::read_to_string(path).expect("key file");
		let second = written.lines().nth(1).expect("the key line").to_string();
		written.push_str(&second);
		written.push('\n');
		std::fs::write(path, written).expect("write");
	}
	assert!(Identity::load(&identity).is_err());
	assert!(Recipient::load(&recipient).is_err());
}

/// The inputs of a derivation, each one a different run of bytes.
const INPUTS: WrapInputs<'static> = WrapInputs {
	x25519_secret: &[1; 32],
	mlkem_secret: &[2; 32],
	recipient_x25519: &[3; 32],
	recipient_mlkem: &[4; 1184],
	ephemeral: &[5; 32],
	ciphertext: &[6; 1088],
};

/// Both the key and the nonce derived from `changed` differ from [`INPUTS`].
fn assert_rederived(changed: WrapInputs<'_>) {
	let (key, nonce) = INPUTS.derive().expect("derive");
	let (other_key, other_nonce) = changed.derive().expect("derive");
	assert_ne!(*key, *other_key);
	assert_ne!(nonce, other_nonce);
}

#[test]
fn the_same_inputs_derive_the_same_key_and_nonce() {
	let (key, nonce) = INPUTS.derive().expect("derive");
	let (again, same) = INPUTS.derive().expect("derive");
	assert_eq!((*key, nonce), (*again, same));
	assert_ne!(key[..nonce.len()], nonce);
}

#[test]
fn the_wrapping_key_depends_on_the_x25519_secret() {
	assert_rederived(WrapInputs {
		x25519_secret: &[9; 32],
		..INPUTS
	});
}

#[test]
fn the_wrapping_key_depends_on_the_mlkem_secret() {
	assert_rederived(WrapInputs {
		mlkem_secret: &[9; 32],
		..INPUTS
	});
}

#[test]
fn the_wrapping_key_depends_on_everything_public() {
	assert_rederived(WrapInputs {
		recipient_x25519: &[9; 32],
		..INPUTS
	});
	assert_rederived(WrapInputs {
		recipient_mlkem: &[9; 1184],
		..INPUTS
	});
	assert_rederived(WrapInputs {
		ephemeral: &[9; 32],
		..INPUTS
	});
	assert_rederived(WrapInputs {
		ciphertext: &[9; 1088],
		..INPUTS
	});
}

#[test]
fn two_wraps_of_one_key_share_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let recipient = Recipient::load(&recipient).expect("recipient");
	let archive_key = [7; KEY_LEN];
	let first = recipient.wrap(&archive_key).expect("wrap");
	let second = recipient.wrap(&archive_key).expect("wrap");
	// The ephemeral key, the ML-KEM ciphertext and the sealed key.
	let sealed = KEY_LEN + 1088;
	assert_ne!(first[..KEY_LEN], second[..KEY_LEN]);
	assert_ne!(first[KEY_LEN..sealed], second[KEY_LEN..sealed]);
	assert_ne!(first[sealed..], second[sealed..]);
	let identity = Identity::load(&identity).expect("identity");
	for wrapped in [first, second] {
		let opened = identity.unwrap_key(&wrapped).expect("unwrap");
		assert_eq!(opened[..], archive_key);
	}
}

/// The key bytes of an identity file, and the line they are on.
fn key_line(path: &Path) -> (String, Vec<u8>) {
	let text = std::fs::read_to_string(path).expect("read");
	let line = text.lines().max_by_key(|line| line.len()).expect("a line");
	(line.to_string(), STANDARD.decode(line).expect("base64"))
}

#[test]
fn an_identity_with_the_public_key_of_another_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, _) = pair(dir.path(), "key");
	let (other, _) = pair(dir.path(), "other");
	let (line, mut bytes) = key_line(&identity);
	let (_, others) = key_line(&other);
	let public = bytes.len() - 1184;
	bytes[public..].copy_from_slice(&others[public..]);
	let text = std::fs::read_to_string(&identity).expect("read");
	std::fs::write(&identity, text.replace(&line, &STANDARD.encode(&bytes))).expect("write");
	let error = Identity::load(&identity).err().expect("a mixed identity");
	assert!(error.contains("not the one of its secret key"), "{error}");
}

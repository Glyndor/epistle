//! What a wrapped archive key is bound to, and what `unwrap_key` refuses.

use std::os::unix::fs::PermissionsExt;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

use super::super::keys::{KEY_LEN, WRAPPED_LEN, WrapInputs, random_key};
use super::*;

const ARCHIVE_KEY: [u8; KEY_LEN] = [7; KEY_LEN];

/// The two public keys of a recipient file.
fn public_keys(path: &Path) -> Vec<u8> {
	let text = std::fs::read_to_string(path).expect("read");
	let line = text.lines().max_by_key(|line| line.len()).expect("a line");
	STANDARD.decode(line).expect("base64")
}

/// [`ARCHIVE_KEY`] wrapped by the steps of `Recipient::wrap`, with `aad`.
fn wrap_with_aad(recipient: &Path, aad: &[u8]) -> Vec<u8> {
	let public = public_keys(recipient);
	let (x25519, mlkem) = public.split_at(KEY_LEN);
	let seed = random_key().expect("seed");
	let ephemeral = PrivateKey::from_private_key(&X25519, &seed).expect("ephemeral");
	let ephemeral_public = ephemeral.compute_public_key().expect("public");
	let shared = agreement::agree(
		&ephemeral,
		UnparsedPublicKey::new(&X25519, x25519),
		(),
		|secret| Ok(secret.to_vec()),
	)
	.expect("agree");
	let (ciphertext, secret) = EncapsulationKey::new(&ML_KEM_768, mlkem)
		.expect("ML-KEM key")
		.encapsulate()
		.expect("encapsulate");
	let (key, nonce) = WrapInputs {
		x25519_secret: &shared,
		mlkem_secret: secret.as_ref(),
		recipient_x25519: x25519,
		recipient_mlkem: mlkem,
		ephemeral: ephemeral_public.as_ref(),
		ciphertext: ciphertext.as_ref(),
	}
	.derive()
	.expect("derive");
	let mut sealed = ARCHIVE_KEY.to_vec();
	LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key[..]).expect("key"))
		.seal_in_place_append_tag(
			Nonce::assume_unique_for_key(nonce),
			Aad::from(aad),
			&mut sealed,
		)
		.expect("seal");
	[ephemeral_public.as_ref(), ciphertext.as_ref(), &sealed].concat()
}

/// Whether a key wrapped with the associated data `aad` makes of the
/// recipient's fingerprint opens.
fn opens_with(aad: impl FnOnce(&[u8]) -> Vec<u8>) -> bool {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let fingerprint = Recipient::load(&recipient)
		.expect("recipient")
		.fingerprint();
	let wrapped = wrap_with_aad(&recipient, &aad(&fingerprint));
	let identity = Identity::load(&identity).expect("identity");
	identity
		.unwrap_key(&wrapped)
		.is_ok_and(|key| key[..] == ARCHIVE_KEY)
}

#[test]
fn the_steps_of_wrap_with_magic_and_fingerprint_open() {
	assert!(opens_with(|fingerprint| [&MAGIC[..], fingerprint].concat()));
}

#[test]
fn a_key_authenticated_with_the_fingerprint_alone_is_refused() {
	assert!(!opens_with(|fingerprint| fingerprint.to_vec()));
}

#[test]
fn a_key_authenticated_with_the_magic_alone_is_refused() {
	assert!(!opens_with(|_| MAGIC.to_vec()));
}

#[test]
fn wrapping_for_a_zero_x25519_half_is_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let text = std::fs::read_to_string(&recipient).expect("read");
	let mut bytes = public_keys(&recipient);
	let line = STANDARD.encode(&bytes);
	bytes[..KEY_LEN].fill(0);
	let text = text.replace(&line, &STANDARD.encode(&bytes));
	std::fs::write(&recipient, text).expect("write");
	let recipient = Recipient::load(&recipient).expect("recipient");
	assert!(recipient.wrap(&ARCHIVE_KEY).is_err());
}

#[test]
fn an_identity_the_world_can_read_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, _) = pair(dir.path(), "key");
	std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o604)).expect("chmod");
	let error = Identity::load(&identity).err().expect("world readable");
	assert!(error.contains("chmod 600"), "{error}");
}

#[test]
fn a_damaged_or_short_wrapped_key_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let recipient = Recipient::load(&recipient).expect("recipient");
	let identity = Identity::load(&identity).expect("identity");
	let wrapped = recipient.wrap(&ARCHIVE_KEY).expect("wrap");
	assert!(identity.unwrap_key(&wrapped).is_ok());
	for at in [WRAPPED_LEN - 1, 0, KEY_LEN + 500] {
		let mut damaged = wrapped.clone();
		damaged[at] ^= 1;
		assert!(identity.unwrap_key(&damaged).is_err(), "byte {at}");
	}
	assert!(identity.unwrap_key(&wrapped[..WRAPPED_LEN - 1]).is_err());
}

#[test]
fn a_key_wrapped_for_one_recipient_does_not_open_for_another() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let (other, _) = pair(dir.path(), "other");
	let recipient = Recipient::load(&recipient).expect("recipient");
	let wrapped = recipient.wrap(&ARCHIVE_KEY).expect("wrap");
	let other = Identity::load(&other).expect("identity");
	assert!(other.unwrap_key(&wrapped).is_err());
}

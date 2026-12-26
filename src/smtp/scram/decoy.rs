//! The salt a SCRAM exchange shows for a login that holds no verifier.
//!
//! A real account shows the salt of its verifier, which does not change. A
//! login nobody holds must show a salt that does not change either, from one
//! attempt to the next and across restarts, or the change would say that the
//! login is not real. The salt is therefore a keyed hash of the login under a
//! key kept in `<data_dir>/scram-decoy.key`. The key is opened at startup the
//! way the log pseudonym key is (see `crate::log_id`).

use std::path::Path;
use std::sync::OnceLock;

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use crate::storage::lock::FileLock;

/// File under the data directory that holds the 32-byte decoy key.
const KEY_FILE: &str = "scram-decoy.key";
/// The sibling lock file that serialises the creation of [`KEY_FILE`].
pub(crate) const LOCK_FILE: &str = ".scram-decoy.lock";
/// The length of a decoy salt, which is the length of a real one.
const SALT_LEN: usize = 16;

/// The key of the data directory, once [`init`] has opened it.
static PROCESS: OnceLock<hmac::Key> = OnceLock::new();
/// A throwaway key for a process that never opened the data directory (library
/// use, unit tests). [`init`] wins over it whenever it runs.
static FALLBACK: OnceLock<hmac::Key> = OnceLock::new();

/// Open the decoy key of `data_dir` at startup, generating and persisting a
/// fresh `0600` key on first use. A second call keeps the first key.
pub fn init(data_dir: &Path) -> std::io::Result<()> {
	if PROCESS.get().is_none() {
		let _ = PROCESS.set(open(data_dir)?);
	}
	Ok(())
}

/// The decoy key kept in `data_dir`, read when present and generated otherwise.
/// The lock makes the creation of the file one at a time: the mail and the
/// certificate processes of one data directory start together, and whichever
/// creates the file first is the key that the other one reads.
pub(crate) fn open(data_dir: &Path) -> std::io::Result<hmac::Key> {
	let _creating = FileLock::acquire(&data_dir.join(LOCK_FILE))?;
	let bytes = crate::storage::load_or_create_key_file(data_dir, KEY_FILE)?;
	Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
}

/// The salt shown for `login` under the process key.
pub fn salt(login: &str) -> Vec<u8> {
	salt_under(process(), login)
}

/// The salt `login` is shown under `key`. The login is folded to lower case, as
/// the names of accounts are.
pub(crate) fn salt_under(key: &hmac::Key, login: &str) -> Vec<u8> {
	let tag = hmac::sign(key, login.to_ascii_lowercase().as_bytes());
	tag.as_ref()[..SALT_LEN].to_vec()
}

fn process() -> &'static hmac::Key {
	if let Some(installed) = PROCESS.get() {
		return installed;
	}
	FALLBACK.get_or_init(|| {
		// If the CSPRNG fails the key stays zero. The session draws its server
		// nonce from the same generator and fails the exchange when that fails,
		// so no salt from this key is sent.
		let mut key = [0u8; 32];
		let _ = SystemRandom::new().fill(&mut key);
		hmac::Key::new(hmac::HMAC_SHA256, &key)
	})
}

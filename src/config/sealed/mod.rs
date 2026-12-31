//! Credentials sealed with the storage key.
//!
//! A secret setting of the configuration, or the content of a secret file,
//! may be written as `enc:v1:<base64>`, the envelope a TOTP secret is stored
//! in. A plain value keeps working. A sealed value is opened when the
//! configuration loads (and, for a file, again by whatever reads it); one
//! that cannot be opened is an error that names the setting, never the
//! literal secret.
//!
//! The readers of secret files do not take the configuration, so the keys a
//! loaded configuration holds are remembered for the life of the process.

use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::config::Config;
use crate::storage::{KeyOwner, MessageCrypto};

mod document;
mod load;

#[cfg(test)]
mod tests;

pub(crate) use document::{Slot, SlotKind, carries_secret, replace, visit};
pub(super) use load::open_loaded;

/// The prefix of a sealed value.
pub(crate) const PREFIX: &str = "enc:v1:";

/// The largest secret file, and the longest sealed value, that is read.
const MAX_SECRET_BYTES: u64 = 64 * 1024;

/// Header, nonce, and tag added before base64 encoding.
const SEALED_OVERHEAD: usize = 35;

/// Largest plain secret whose sealed form fits in a secret file.
const MAX_PLAIN_SECRET_BYTES: usize =
	((MAX_SECRET_BYTES as usize - PREFIX.len()) / 4 * 3) - SEALED_OVERHEAD;

/// How many sets of keys the process remembers.
const MAX_KEYRINGS: usize = 64;

/// The keys of the configurations loaded. A server loads one configuration,
/// and a key that is not the right one opens nothing.
static KEYS: Mutex<Vec<MessageCrypto>> = Mutex::new(Vec::new());

/// What a loaded configuration says about its secrets: the names of the
/// settings, never a value.
#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
	/// Settings that are sealed.
	pub(crate) sealed: Vec<String>,
	/// Settings that are readable although a storage key is configured.
	pub(crate) plain: Vec<String>,
}

/// Whether `value` is in the sealed form.
///
/// The prefix is reserved in secret settings and secret files, on purpose: a
/// value that carries it and does not open is refused and never used as the
/// secret, so a damaged or cut envelope is not sent to anybody. A secret that
/// really begins with the prefix is sealed like any other, with
/// `epistle secret seal`.
pub(crate) fn is_sealed(value: &str) -> bool {
	value.starts_with(PREFIX)
}

/// `plain` sealed under the server storage key. Every call draws a new nonce,
/// so equal secrets have different sealed values.
pub(crate) fn seal(crypto: &MessageCrypto, plain: &str) -> Result<String, String> {
	if plain.len() > MAX_PLAIN_SECRET_BYTES {
		return Err(format!(
			"secret is too large to seal; the limit is {MAX_PLAIN_SECRET_BYTES} bytes"
		));
	}
	let envelope = crypto
		.seal_for(&KeyOwner::Server, plain.as_bytes())
		.map_err(|error| error.to_string())?;
	let sealed = format!("{PREFIX}{}", BASE64.encode(envelope));
	if sealed.len() as u64 > MAX_SECRET_BYTES {
		return Err("sealed secret is too large for a secret file".into());
	}
	Ok(sealed)
}

/// `text` with its `${VAR}` references substituted, as loading the
/// configuration does.
pub(crate) fn expanded(text: &str) -> Result<String, String> {
	super::env::expand_env(text)
		.map(|(expanded, _)| expanded)
		.map_err(|error| error.to_string())
}

/// The secret a sealed `value` holds, and whether a key other than the
/// current server key opened it. `None` when no key of `crypto` opens it.
pub(crate) fn open(crypto: &MessageCrypto, value: &str) -> Option<(String, bool)> {
	let encoded = value.strip_prefix(PREFIX)?;
	if encoded.len() as u64 > 2 * MAX_SECRET_BYTES {
		return None;
	}
	let envelope = BASE64.decode(encoded).ok()?;
	let (plain, owner) = crypto.open_owned(&envelope).ok()?;
	let plain = String::from_utf8(plain).ok()?;
	Some((plain, owner != KeyOwner::Server))
}

/// Remember the keys of `crypto` for the readers of secret files.
fn install(crypto: &MessageCrypto) {
	let listing = crypto.key_listing();
	if listing.is_empty() {
		return;
	}
	let mut held = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
	held.retain(|other| other.key_listing() != listing);
	if held.len() >= MAX_KEYRINGS {
		held.remove(0);
	}
	held.push(crypto.clone());
}

/// The message for a sealed setting that does not open.
pub(crate) fn unopened(setting: &str) -> String {
	format!(
		"{setting} is sealed (it begins with {PREFIX}, which is reserved for sealed values) and \
		 cannot be opened with the storage key of this configuration: restore the key that \
		 sealed it, or, if that text is the secret itself, seal it with `epistle secret seal` \
		 and put the result in its place (`epistle secret seal --all` refuses such a value)"
	)
}

/// `text` as read from a secret file: unchanged when plain, opened when
/// sealed.
pub(crate) fn reveal(setting: &str, text: String) -> Result<String, String> {
	if !is_sealed(&text) {
		return Ok(text);
	}
	let held = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
	held.iter()
		.rev()
		.find_map(|crypto| open(crypto, &text))
		.map(|(plain, _)| plain)
		.ok_or_else(|| unopened(setting))
}

/// The form a command writes a new secret in: sealed when `[storage]` has
/// `encrypt_at_rest` on, or when the value it replaces was sealed.
pub(crate) fn seal_for_write(
	config: &Config,
	value: &str,
	was_sealed: bool,
) -> Result<String, String> {
	let at_rest = config
		.storage
		.as_ref()
		.is_some_and(|storage| storage.encrypt_at_rest);
	if !(at_rest || was_sealed) || is_sealed(value) {
		return Ok(value.to_string());
	}
	let crypto = MessageCrypto::from_full_config(config).map_err(|error| error.to_string())?;
	seal(&crypto, value)
}

/// The form a command writes the NEW secret of `setting` in, sealed under the
/// rule of [`seal_for_write`]. It is the operator's own text, so one that
/// begins with the reserved prefix is sealed like any other, and refused where
/// nothing is sealed: in the clear it would be read as a sealed value.
pub(crate) fn seal_new(
	config: &Config,
	setting: &str,
	value: &str,
	was_sealed: bool,
) -> Result<String, String> {
	let at_rest = config
		.storage
		.as_ref()
		.is_some_and(|storage| storage.encrypt_at_rest);
	if !(at_rest || was_sealed) {
		if is_sealed(value) {
			return Err(unstorable(setting));
		}
		return Ok(value.to_string());
	}
	let crypto = MessageCrypto::from_full_config(config).map_err(|error| error.to_string())?;
	seal(&crypto, value)
}

/// The refusal of a secret that begins with the prefix where it would be
/// written in the clear.
pub(crate) fn unstorable(setting: &str) -> String {
	format!(
		"{setting}: a secret that begins with {PREFIX} cannot be stored in the clear, where that \
		 prefix marks a sealed value: set [storage] encrypt_at_rest = true with an encryption \
		 key and run the command again, or use a secret that does not begin with it"
	)
}

/// Why `init` left what it wrote in the clear, after `error`.
pub(crate) fn left_in_plaintext(error: &str) -> String {
	// `seal --all` stops at a value that only looks sealed.
	let remedy = if error.contains(PREFIX) {
		"each is sealed on its own with `epistle secret seal` (one value on stdin)"
	} else {
		"`epistle secret seal --all` runs"
	};
	format!("{error}; they stay in plaintext until {remedy}")
}

/// The content of a regular file of at most [`MAX_SECRET_BYTES`] bytes,
/// opened without waiting on a fifo.
pub(crate) fn read_bounded(path: &Path) -> std::io::Result<String> {
	let mut options = std::fs::OpenOptions::new();
	options.read(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.custom_flags(libc::O_NONBLOCK);
	}
	let file = crate::privdrop::identity::open_with(&options, path)?;
	if !file.metadata()?.is_file() {
		return Err(std::io::Error::other("it is not a regular file"));
	}
	read_capped(file)
}

/// The content of an open secret file of at most [`MAX_SECRET_BYTES`] bytes.
pub(crate) fn read_capped(file: std::fs::File) -> std::io::Result<String> {
	let mut text = String::new();
	file.take(MAX_SECRET_BYTES + 1).read_to_string(&mut text)?;
	if text.len() as u64 > MAX_SECRET_BYTES {
		return Err(std::io::Error::other("it is too large for a secret file"));
	}
	Ok(text)
}

//! The public keys of an account's end-to-end encryption: OpenPGP
//! certificates and S/MIME certificates, kept so that others can find them.
//!
//! The server holds public keys only. It encrypts and signs nothing, and a
//! file with private material is refused. Nothing is verified
//! cryptographically: a certificate is read far enough to tell that it is one
//! certificate, that it names an address of the account, and what its
//! fingerprint is.
//!
//! An account's keys are kept in `<account>/.public-keys.json`, inside its
//! mailbox directory, so removing the account removes them. The command line
//! goes through the methods here.

use std::io;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

use super::{AccountStore, HeldAccounts, StoreError, account_folder};
use crate::smtp::address::Address;
use crate::smtp::directory::{Directory, Resolution};
use crate::util::path_component::AccountName;

mod openpgp;
mod smime;

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod rules_tests;
#[cfg(test)]
mod tests;

/// The file of an account's keys, in its mailbox directory.
const FILE: &str = ".public-keys.json";
/// The lock writers of that file take.
const LOCK_FILE: &str = ".public-keys.lock";

/// The most bytes a key file handed in may have, armor included.
pub const MAX_INPUT_BYTES: usize = 96 * 1024;
/// The most bytes one key may have once decoded.
pub const MAX_KEY_BYTES: usize = 64 * 1024;
/// The most keys an account holds.
pub const MAX_KEYS: usize = 8;
/// The most distinct addresses one key may name.
pub const MAX_ADDRESSES: usize = 16;

/// What kind of key it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
	/// An OpenPGP certificate (a transferable public key).
	Openpgp,
	/// An S/MIME certificate (X.509).
	Smime,
}

impl KeyKind {
	/// The name the commands use.
	pub fn name(self) -> &'static str {
		match self {
			KeyKind::Openpgp => "openpgp",
			KeyKind::Smime => "smime",
		}
	}
}

/// One public key of an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
	/// OpenPGP or S/MIME.
	pub kind: KeyKind,
	/// Lowercase hex: the OpenPGP fingerprint, or the SHA-256 of an S/MIME
	/// certificate.
	pub fingerprint: String,
	/// The addresses the key names, in their stored form.
	pub addresses: Vec<String>,
	/// The key itself, base64 of its binary form.
	pub data: String,
}

impl PublicKey {
	/// The binary form of the key.
	pub fn bytes(&self) -> io::Result<Vec<u8>> {
		BASE64
			.decode(&self.data)
			.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
	}
}

/// Why a key is not taken, listed or removed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
	/// The file holds private material.
	#[error("the file holds private key material; only a public key is accepted")]
	Private,
	/// Not a key this server reads.
	#[error("not a public key this server reads: {0}")]
	Invalid(&'static str),
	/// Over [`MAX_INPUT_BYTES`] or [`MAX_KEY_BYTES`].
	#[error("the key is too large")]
	TooLarge,
	/// The key names no address of the account.
	#[error("the key names none of the account's addresses")]
	Unmatched,
	/// The account holds this key already.
	#[error("the account already has this key")]
	Duplicate,
	/// The account holds [`MAX_KEYS`] keys.
	#[error("the account holds as many public keys as it may")]
	Full,
	/// No account of that name.
	#[error("no such account")]
	NoAccount,
	/// The account holds no key with that fingerprint.
	#[error("no such public key")]
	NotFound,
	/// The account is being removed.
	#[error("the account is being removed")]
	BeingRemoved,
	/// The account store could not be read.
	#[error(transparent)]
	Store(#[from] StoreError),
	/// The keys could not be read or written.
	#[error(transparent)]
	Io(#[from] io::Error),
}

/// A key as read from what was handed in.
pub(crate) struct Parsed {
	kind: KeyKind,
	bytes: Vec<u8>,
	fingerprint: String,
	addresses: Vec<String>,
}

/// Read one public key: an armored or binary OpenPGP certificate, or a PEM or
/// DER S/MIME certificate.
pub(crate) fn parse(input: &[u8]) -> Result<Parsed, KeyError> {
	if input.len() > MAX_INPUT_BYTES {
		return Err(KeyError::TooLarge);
	}
	let marker = b"PRIVATE KEY";
	if input.windows(marker.len()).any(|window| window == marker) {
		return Err(KeyError::Private);
	}
	let text = std::str::from_utf8(input).ok().map(str::trim);
	if let Some(text) = text
		&& text.starts_with("-----BEGIN ")
	{
		if text.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
			return read_openpgp(openpgp::dearmor(text)?);
		}
		if text.starts_with("-----BEGIN CERTIFICATE-----") {
			return read_smime(smime::from_pem(text)?);
		}
		return Err(KeyError::Invalid(
			"the armor is neither a PGP public key block nor a certificate",
		));
	}
	match input.first() {
		// Every OpenPGP packet starts with the high bit set.
		Some(first) if first & 0x80 != 0 => read_openpgp(input.to_vec()),
		// A DER certificate is a SEQUENCE.
		Some(0x30) => read_smime(input.to_vec()),
		_ => Err(KeyError::Invalid("no certificate in the file")),
	}
}

fn read_openpgp(bytes: Vec<u8>) -> Result<Parsed, KeyError> {
	if bytes.len() > MAX_KEY_BYTES {
		return Err(KeyError::TooLarge);
	}
	let certificate = openpgp::read(&bytes)?;
	Ok(Parsed {
		kind: KeyKind::Openpgp,
		fingerprint: certificate.fingerprint,
		addresses: certificate.addresses,
		bytes,
	})
}

fn read_smime(bytes: Vec<u8>) -> Result<Parsed, KeyError> {
	if bytes.len() > MAX_KEY_BYTES {
		return Err(KeyError::TooLarge);
	}
	let certificate = smime::read(&bytes)?;
	Ok(Parsed {
		kind: KeyKind::Smime,
		fingerprint: certificate.fingerprint,
		addresses: certificate.addresses,
		bytes,
	})
}

/// Add `address`, in its stored form, to `addresses` once, up to
/// [`MAX_ADDRESSES`].
fn push_address(addresses: &mut Vec<String>, address: &str) -> Result<(), KeyError> {
	let address = crate::util::address::normalize(address);
	if Address::parse(&address).is_err() || addresses.contains(&address) {
		return Ok(());
	}
	if addresses.len() >= MAX_ADDRESSES {
		return Err(KeyError::Invalid("the key names too many addresses"));
	}
	addresses.push(address);
	Ok(())
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
	/// The identifier of the account that wrote the file; a file of an earlier
	/// holder of the name reads as empty.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	account_id: Option<String>,
	#[serde(default)]
	keys: Vec<PublicKey>,
}

fn file_of(data_dir: &Path, account: &str) -> io::Result<std::path::PathBuf> {
	AccountName::new(account)?.root(data_dir)?.file(FILE)
}

/// The keys of the account `account`, as its current holder sees them. A
/// missing file is no keys; one that cannot be read or parsed is an error.
pub(crate) fn read(data_dir: &Path, account: &str) -> io::Result<Vec<PublicKey>> {
	let text = match std::fs::read(file_of(data_dir, account)?) {
		Ok(text) => text,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error),
	};
	let stored: Stored = serde_json::from_slice(&text).map_err(|error| {
		crate::storage::unparsable::json_io_error("the public keys file", &error)
	})?;
	let holder = account_folder::current_id(data_dir, account)?;
	if crate::storage::is_foreign(stored.account_id.as_deref(), holder) {
		return Ok(Vec::new());
	}
	Ok(stored.keys)
}

fn write(data_dir: &Path, account: &str, keys: Vec<PublicKey>) -> io::Result<()> {
	let stored = Stored {
		account_id: account_folder::current_id(data_dir, account)?.map(|id| id.to_string()),
		keys,
	};
	let text = serde_json::to_vec(&stored).map_err(io::Error::other)?;
	crate::storage::write_secret(&file_of(data_dir, account)?, &text)
}

/// One key that is published for one address.
pub(crate) struct Published {
	/// The domain of the address.
	pub(crate) domain: String,
	/// The local part of the address.
	pub(crate) local: String,
	/// The key.
	pub(crate) key: PublicKey,
}

/// Every key of every account, once for each address it names that is in one
/// of `domains` and that `directory` delivers to the account that holds the
/// key. An account whose keys cannot be read is left out, and so is a key whose
/// data does not decode: one damaged file does not stop the other answers.
pub(crate) fn published(
	data_dir: &Path,
	directory: &Directory,
	domains: &[String],
) -> io::Result<Vec<Published>> {
	let entries = match std::fs::read_dir(data_dir.join("accounts")) {
		Ok(entries) => entries,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error),
	};
	let mut found = Vec::new();
	for entry in entries {
		let entry = entry?;
		let Ok(account) = entry.file_name().into_string() else {
			continue;
		};
		let keys = match read(data_dir, &account) {
			Ok(keys) => keys,
			Err(error) => {
				tracing::warn!(%error, "the public keys of an account cannot be read");
				continue;
			}
		};
		for key in keys {
			if let Err(error) = key.bytes() {
				tracing::warn!(%error, "a public key cannot be decoded and is left out");
				continue;
			}
			for text in &key.addresses {
				let Ok(address) = Address::parse(text) else {
					continue;
				};
				let domain = address.domain().to_ascii_lowercase();
				if !domains
					.iter()
					.any(|served| served.eq_ignore_ascii_case(&domain))
				{
					continue;
				}
				if !matches!(directory.resolve(&address), Resolution::Account(holder) if holder == account)
				{
					continue;
				}
				found.push(Published {
					domain,
					local: address.local_part().to_string(),
					key: key.clone(),
				});
			}
		}
	}
	// The order of a directory listing is not one: a client reads the same
	// bytes each time.
	found.sort_by(|a, b| {
		(&a.domain, &a.local, &a.key.fingerprint).cmp(&(&b.domain, &b.local, &b.key.fingerprint))
	});
	Ok(found)
}

impl AccountStore {
	/// The public keys of the account `account`.
	pub fn public_keys(&self, account: &str) -> Result<Vec<PublicKey>, KeyError> {
		if !self.has_account(account) {
			return Err(KeyError::NoAccount);
		}
		Ok(read(self.data_dir(), account)?)
	}

	/// Whether an account of this name exists in any source.
	fn has_account(&self, account: &str) -> bool {
		self.account_known(account)
			|| self
				.directory_account_views()
				.iter()
				.any(|(name, _)| name == account)
	}

	/// Add the key in `input` to the account `account`. The key must name one
	/// of the account's addresses.
	pub fn add_public_key(&self, account: &str, input: &[u8]) -> Result<PublicKey, KeyError> {
		self.add_public_key_held(&self.hold_accounts()?, account, input)
	}

	/// [`Self::add_public_key`] under a hold of the accounts the caller already
	/// took.
	pub(crate) fn add_public_key_held(
		&self,
		held: &HeldAccounts<'_>,
		account: &str,
		input: &[u8],
	) -> Result<PublicKey, KeyError> {
		let parsed = parse(input)?;
		// The hold lasts until the write ends, so that no removal of the account
		// begins in between and the file cannot outlive the account.
		if held.removal_pending(account) {
			return Err(KeyError::BeingRemoved);
		}
		let addresses = held
			.addresses_of(account)
			.or_else(|| {
				self.directory_account_views()
					.into_iter()
					.find(|(name, _)| name == account)
					.map(|(_, addresses)| addresses)
			})
			.ok_or(KeyError::NoAccount)?;
		let own = addresses
			.iter()
			.map(|address| crate::util::address::normalize(address))
			.any(|address| parsed.addresses.contains(&address));
		if !own {
			return Err(KeyError::Unmatched);
		}
		let _lock = crate::storage::lock::account_file_lock(self.data_dir(), account, LOCK_FILE)?;
		let mut keys = read(self.data_dir(), account)?;
		if keys.iter().any(|key| key.fingerprint == parsed.fingerprint) {
			return Err(KeyError::Duplicate);
		}
		if keys.len() >= MAX_KEYS {
			return Err(KeyError::Full);
		}
		let key = PublicKey {
			kind: parsed.kind,
			fingerprint: parsed.fingerprint,
			addresses: parsed.addresses,
			data: BASE64.encode(&parsed.bytes),
		};
		keys.push(key.clone());
		write(self.data_dir(), account, keys)?;
		Ok(key)
	}

	/// Remove the key with `fingerprint` from the account `account`, and
	/// return it.
	pub fn remove_public_key(
		&self,
		account: &str,
		fingerprint: &str,
	) -> Result<PublicKey, KeyError> {
		self.remove_public_key_held(&self.hold_accounts()?, account, fingerprint)
	}

	/// [`Self::remove_public_key`] under a hold of the accounts the caller
	/// already took.
	pub(crate) fn remove_public_key_held(
		&self,
		held: &HeldAccounts<'_>,
		account: &str,
		fingerprint: &str,
	) -> Result<PublicKey, KeyError> {
		if held.removal_pending(account) {
			return Err(KeyError::BeingRemoved);
		}
		if !self.has_account(account) {
			return Err(KeyError::NoAccount);
		}
		let _lock = crate::storage::lock::account_file_lock(self.data_dir(), account, LOCK_FILE)?;
		let mut keys = read(self.data_dir(), account)?;
		let at = keys
			.iter()
			.position(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint))
			.ok_or(KeyError::NotFound)?;
		let removed = keys.remove(at);
		write(self.data_dir(), account, keys)?;
		Ok(removed)
	}
}

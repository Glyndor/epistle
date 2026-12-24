//! A dynamic account's TOTP secret, and how it is kept at rest.
//!
//! Split out so [`super::AccountStore`] in `mod.rs` stays under the
//! per-file code-line budget.
//!
//! With at-rest encryption on ([`crate::storage::MessageCrypto`]) the
//! secret is written to `accounts.toml` as `enc:v1:<base64>`, the base64
//! of the same envelope message files use. Without it the base32 secret
//! is written as before. A value without the prefix is cleartext from an
//! older version (or from a store without a key): it is still read, and
//! the next write of `accounts.toml` under a key seals it.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::storage::{KeyOwner, MessageCrypto};

/// Prefix of a sealed secret. The version lets the format change later
/// without guessing at what an old value holds.
const SEALED_PREFIX: &str = "enc:v1:";

/// What the directory gets for a secret it cannot decrypt (no key, wrong
/// key, tampered value). `!` is not base32, so every code is rejected and
/// the primary password fails closed instead of skipping TOTP.
const UNREADABLE_SECRET: &str = "!unreadable";

/// The on-disk form of `secret`: sealed under `crypto` when encryption is
/// on, unchanged otherwise or when it is already sealed under the current
/// server key. A value only a retired server key opens is resealed under
/// the current one, so a key rotation does not depend on the retired key
/// forever.
fn seal(crypto: &MessageCrypto, secret: &str) -> Result<String, super::StoreError> {
	if secret.starts_with(SEALED_PREFIX) {
		if let Some(plain) = under_retired_key(crypto, secret) {
			let envelope = crypto.seal_for(&KeyOwner::Server, &plain)?;
			return Ok(format!("{SEALED_PREFIX}{}", BASE64.encode(envelope)));
		}
		return Ok(secret.to_string());
	}
	let envelope = crypto.encode(secret.as_bytes())?;
	if !crate::storage::is_envelope(&envelope) {
		// Encryption is off: `encode` handed the cleartext back.
		return Ok(secret.to_string());
	}
	Ok(format!("{SEALED_PREFIX}{}", BASE64.encode(envelope)))
}

/// The opened secret of a sealed value that a key other than the current
/// server key opens, or `None`.
fn under_retired_key(crypto: &MessageCrypto, stored: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
	let envelope = BASE64.decode(stored.strip_prefix(SEALED_PREFIX)?).ok()?;
	match crypto.open_owned(&envelope) {
		Ok((plain, owner)) if owner != KeyOwner::Server => Some(zeroize::Zeroizing::new(plain)),
		_ => None,
	}
}

/// The base32 secret for a stored value, or [`UNREADABLE_SECRET`] when a
/// sealed value cannot be opened.
pub(super) fn open(crypto: &MessageCrypto, stored: &str) -> String {
	let Some(encoded) = stored.strip_prefix(SEALED_PREFIX) else {
		return stored.to_string();
	};
	let opened = BASE64
		.decode(encoded)
		.ok()
		// A sealed value must carry the envelope; without it `decode` would
		// hand back the bytes unchanged as if they were cleartext.
		.filter(|envelope| crate::storage::is_envelope(envelope))
		.and_then(|envelope| crypto.decode(&envelope).ok())
		.and_then(|plain| String::from_utf8(plain).ok());
	opened.unwrap_or_else(|| {
		tracing::warn!(
			target: "epistle::auth",
			event = "totp.secret.unreadable",
			"a stored TOTP secret cannot be decrypted; that account's password login fails until the key is restored"
		);
		UNREADABLE_SECRET.to_string()
	})
}

impl super::AccountStore {
	/// Set or clear a dynamic account's base32 TOTP secret (RFC 6238).
	pub fn set_totp(&self, name: &str, secret: Option<String>) -> Result<(), super::StoreError> {
		self.set_totp_if(name, secret, |_| true)
	}

	/// [`set_totp`](Self::set_totp) for a caller whose reach over the account
	/// was decided before the secret was made: `authorize` is asked about the
	/// account as it is under the store's lock, just before it is changed, and
	/// a refusal answers like an account that does not exist, with the secret
	/// left as it was. The account may have moved out of the caller's reach in
	/// between.
	pub fn set_totp_if(
		&self,
		name: &str,
		secret: Option<String>,
		authorize: impl FnOnce(&super::DynamicAccount) -> bool,
	) -> Result<(), super::StoreError> {
		let stored = secret
			.map(|secret| seal(&self.crypto, &secret))
			.transpose()?;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| super::StoreError::NotFound(name.to_string()))?;
			if !authorize(target) {
				return Err(super::StoreError::NotFound(name.to_string()));
			}
			target.totp_secret = stored;
			super::credential_reset::second_factor_replaced(target);
			Ok(())
		})?;
		Ok(())
	}

	/// Rewrite `accounts.toml` so every TOTP secret that only a retired
	/// server key opens is sealed under the current one. Returns how many
	/// there were; nothing is written when there are none.
	pub fn reseal_totp(&self) -> Result<usize, super::StoreError> {
		let stale = self
			.dynamic_accounts()
			.iter()
			.filter_map(|account| account.totp_secret.as_deref())
			.filter(|secret| under_retired_key(&self.crypto, secret).is_some())
			.count();
		if stale > 0 {
			// Writing the file runs every secret through `seal`.
			self.mutate_store(|_| Ok(()))?;
		}
		Ok(stale)
	}

	/// Attach the at-rest encryption handle that protects the TOTP secret.
	pub fn with_crypto(mut self, crypto: MessageCrypto) -> Self {
		self.crypto = crypto;
		self.rebuild_directory();
		self
	}

	/// The rows as they go to disk: every cleartext TOTP secret sealed when
	/// encryption is on, so a value from an older version does not outlive
	/// the next write.
	pub(super) fn sealed_for_disk(
		&self,
		dynamic: &[super::DynamicAccount],
	) -> Result<Vec<super::DynamicAccount>, super::StoreError> {
		dynamic
			.iter()
			.map(|account| {
				let mut account = account.clone();
				if let Some(secret) = &account.totp_secret {
					account.totp_secret = Some(seal(&self.crypto, secret)?);
				}
				Ok(account)
			})
			.collect()
	}
}

#[cfg(test)]
mod tests;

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
use crate::util::secret::Secret;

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
pub(super) fn seal(crypto: &MessageCrypto, secret: &str) -> Result<String, super::StoreError> {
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
fn under_retired_key(crypto: &MessageCrypto, stored: &str) -> Option<Secret<Vec<u8>>> {
	let envelope = BASE64.decode(stored.strip_prefix(SEALED_PREFIX)?).ok()?;
	match crypto.open_owned(&envelope) {
		Ok((plain, owner)) if owner != KeyOwner::Server => Some(Secret::new(plain)),
		_ => None,
	}
}

/// The base32 secret for a stored value, or [`UNREADABLE_SECRET`] when a
/// sealed value cannot be opened.
pub(super) fn open(crypto: &MessageCrypto, stored: &str) -> String {
	try_open(crypto, stored).unwrap_or_else(|| {
		tracing::warn!(
			target: "epistle::auth",
			event = "totp.secret.unreadable",
			"a stored TOTP secret cannot be decrypted; that account's password login fails until the key is restored"
		);
		UNREADABLE_SECRET.to_string()
	})
}

/// The base32 secret for a stored value, or `None` when a sealed value cannot
/// be opened.
pub(super) fn try_open(crypto: &MessageCrypto, stored: &str) -> Option<String> {
	let Some(encoded) = stored.strip_prefix(SEALED_PREFIX) else {
		return Some(stored.to_string());
	};
	BASE64
		.decode(encoded)
		.ok()
		// A sealed value must carry the envelope; without it `decode` would
		// hand back the bytes unchanged as if they were cleartext.
		.filter(|envelope| crate::storage::is_envelope(envelope))
		.and_then(|envelope| crypto.decode(&envelope).ok())
		.and_then(|plain| String::from_utf8(plain).ok())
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
		match self.replace_totp(name, secret, authorize, |_, _| Ok(()))? {
			Some(unsynced) => Err(super::StoreError::Io(unsynced)),
			None => Ok(()),
		}
	}

	/// [`Self::set_totp_if`] with the second-factor records of the change.
	///
	/// Lock order: the accounts lock is taken first, then the ledger lock, in
	/// every path. `records` runs under the accounts lock, after `authorize`
	/// has passed, and writes the records of the change, answering what it
	/// replaced in `undo`. When the accounts write fails, those writes are put
	/// back, so a refused or failed change leaves the records as they were.
	/// Records of a replaced secret are dropped only when no other account
	/// still uses that secret.
	///
	/// A secret that waits for its first code was asked for before this change,
	/// so it is dropped with it. `records` is told the one that waited, as the
	/// records kept it, or why they could not be asked. Records that cannot be
	/// used do not stop the change: the credential marker, which the change
	/// moves, still refuses that secret.
	///
	/// An `accounts.toml` that is in place but could not be made durable is a
	/// change made: its records stay, and the error is answered beside success.
	pub(crate) fn replace_totp(
		&self,
		name: &str,
		secret: Option<String>,
		authorize: impl FnOnce(&super::DynamicAccount) -> bool,
		records: impl FnOnce(
			std::io::Result<Option<&str>>,
			&mut Vec<super::second_factor::Undo>,
		) -> std::io::Result<()>,
	) -> Result<Option<std::io::Error>, super::StoreError> {
		let secret = secret.map(Secret::new);
		let stored = secret
			.as_ref()
			.map(|secret| seal(&self.crypto, secret))
			.transpose()?;
		let mut previous = None;
		let mut undo = Vec::new();
		let mut replaced: Option<String> = None;
		let mut dropped = None;
		let written = self.mutate_store_bounded(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| super::StoreError::NotFound(name.to_string()))?;
			if !authorize(target) {
				return Err(super::StoreError::NotFound(name.to_string()));
			}
			previous = std::mem::replace(&mut target.totp_secret, stored);
			super::credential_reset::second_factor_replaced(target);
			let waited = self.factor_ledger().take_waiting(name).map(|taken| {
				dropped = taken;
				dropped.as_ref().map(super::second_factor::Dropped::secret)
			});
			if let Err(error) = &waited {
				tracing::warn!(
					target: "epistle::auth",
					event = "totp.records.not_removed",
					error = %error,
					"a waiting second factor could not be dropped; it is refused all the same"
				);
			}
			records(waited, &mut undo).map_err(super::StoreError::Io)?;
			// The same secret set again keeps the step it was last accepted at.
			let Some(previous) = previous.as_deref() else {
				return Ok(());
			};
			let old = try_open(&self.crypto, previous);
			if secret
				.as_ref()
				.is_some_and(|secret| old.as_deref() == Some(secret.as_str()))
			{
				return Ok(());
			}
			let Some(old) = old else {
				tracing::warn!(
					target: "epistle::auth",
					event = "totp.records.not_removed",
					"a replaced second factor cannot be opened, so its records stay"
				);
				return Ok(());
			};
			replaced = Some(old);
			Ok(())
		});
		let unsynced = match written {
			Ok(()) => None,
			Err(super::StoreError::Io(error)) if crate::storage::renamed(&error) => Some(error),
			Err(error) => {
				for change in undo.into_iter().rev() {
					if let Err(restore) = change.restore() {
						tracing::warn!(
							target: "epistle::auth",
							event = "totp.records.not_restored",
							error = %restore,
							"the second-factor records of a refused change could not be put back"
						);
					}
				}
				if let Some(dropped) = dropped {
					dropped.put_back();
				}
				return Err(error);
			}
		};
		if let Some(old) = replaced
			&& let Err(error) = self.forget_replaced(&old)
		{
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_removed",
				error = %error,
				"the records of a replaced second factor could not be removed"
			);
		}
		Ok(unsynced)
	}

	/// Drop the records of the secret `old`, which an account held before,
	/// unless an account in `accounts.toml` keeps it, the one that changed
	/// included: it may hold `old` again by now. This runs once
	/// `accounts.toml` holds the new secret: a crash before that leaves the
	/// records in place, never the old secret without them.
	pub(in crate::directory_store) fn forget_replaced(
		&self,
		old: &str,
	) -> Result<(), super::StoreError> {
		let _accounts =
			super::second_factor::lock_bounded(&self.path).map_err(super::StoreError::Io)?;
		let text = super::reload_api::read_state(&self.path)?;
		let parsed: super::DynamicFile = toml::from_str(&text).map_err(|error| {
			super::StoreError::Invalid(crate::storage::unparsable::unparsable(
				"accounts.toml",
				crate::storage::unparsable::toml_place(&text, &error),
			))
		})?;
		let accounts = super::normalize::file(parsed).accounts;
		if kept_by_any(self, &accounts, old) {
			return Ok(());
		}
		self.factor_ledger().forget_undoable(old)?;
		Ok(())
	}
}

/// Whether any account in `accounts` keeps `secret` as its second factor,
/// the account that changed it included. Two accounts may share a secret, and
/// the records of a secret belong to both.
pub(crate) fn kept_by_any(
	store: &super::AccountStore,
	accounts: &[super::DynamicAccount],
	secret: &str,
) -> bool {
	accounts.iter().any(|account| {
		account
			.totp_secret
			.as_deref()
			.and_then(|stored| try_open(&store.crypto, stored))
			.as_deref()
			== Some(secret)
	})
}

impl super::AccountStore {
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

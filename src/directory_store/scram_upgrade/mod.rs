//! SCRAM verifier upgrade hook.
//!
//! The directory calls back through [`ScramUpgrader`] after a cleartext
//! authentication succeeds against a dynamic account whose stored
//! verifier was derived with fewer than the current iteration
//! constant. The trait lives here so [`super::AccountStore`] can
//! implement it without bloating `mod.rs` past the per-file
//! code-line budget; `mod.rs` only re-exports the two names so
//! `super::Directory::with_scram_upgrader` and the tests can keep
//! referring to them.

use std::sync::Weak;

use crate::smtp::scram::ScramStored;

/// Hook the directory calls back into when a cleartext authentication
/// succeeds against a dynamic account whose stored SCRAM verifier is below
/// the current iteration constant. The store owns the on-disk row, so the
/// directory carries the upgrader as an opaque trait object instead of a
/// back-reference to the store itself. `Debug` keeps the `Directory`
/// derive happy (the `scram_upgrader` field is part of the directory's
/// debug output).
pub trait ScramUpgrader: std::fmt::Debug + Send + Sync {
	/// Re-derive `account`'s verifier from the `password` that just
	/// authenticated. The implementor decides whether a rewrite is due and
	/// pays the PBKDF2 cost only then. Errors are swallowed: a write failure
	/// must not change the authentication outcome that triggered it.
	fn upgrade(&self, account: &str, password: &str);

	/// Rewrite `account`'s password hash from the `password` that just
	/// verified against `verified_hash`, when that hash is weaker than the
	/// cost in force. The implementor writes only if the row still holds
	/// `verified_hash`. Errors are swallowed for the same reason as in
	/// [`Self::upgrade`]. The default does nothing.
	fn rehash_password(&self, _account: &str, _verified_hash: &str, _password: &str) {}

	/// Rewrite the hash of `account`'s app password `label` from the
	/// `password` that just verified against `verified_hash`, when that hash
	/// is weaker than the cost in force. Same contract as
	/// [`Self::rehash_password`]: best-effort, written only if the app
	/// password still holds `verified_hash`. The default does nothing.
	fn rehash_app_password(
		&self,
		_account: &str,
		_label: &str,
		_verified_hash: &str,
		_password: &str,
	) {
	}
}

/// The default upgrader: no upgrade until the store is shared through
/// [`super::AccountStore::into_shared`]. Keeps the
/// `Directory::authenticate_with_ip` path write-free in unit tests and CLI
/// callers that build a store without ever opening a live runtime.
#[derive(Debug, Clone, Copy)]
pub struct NoopScramUpgrader;

impl ScramUpgrader for NoopScramUpgrader {
	fn upgrade(&self, _account: &str, _password: &str) {}
}

/// The upgrader [`super::AccountStore::into_shared`] wires into the
/// directories the store builds. The reference is weak because the store
/// owns those directories: a strong one would be a cycle that keeps the
/// store alive forever.
#[derive(Debug)]
pub(super) struct StoreUpgrader(pub(super) Weak<super::AccountStore>);

impl ScramUpgrader for StoreUpgrader {
	fn upgrade(&self, account: &str, password: &str) {
		if let Some(store) = self.0.upgrade() {
			store.upgrade_scram(account, password);
		}
	}

	fn rehash_password(&self, account: &str, verified_hash: &str, password: &str) {
		if let Some(store) = self.0.upgrade() {
			store.rehash_password(account, verified_hash, password);
		}
	}

	fn rehash_app_password(&self, account: &str, label: &str, verified_hash: &str, password: &str) {
		if let Some(store) = self.0.upgrade() {
			store.rehash_app_password(account, label, verified_hash, password);
		}
	}
}

impl super::AccountStore {
	/// Replace `account`'s verifier with one derived at the current
	/// iteration count under a fresh salt, when SCRAM is enabled and the
	/// stored verifier is below that count. An account without a verifier
	/// is left without one.
	pub(super) fn upgrade_scram(&self, account: &str, password: &str) {
		if !self.scram_enabled {
			return;
		}
		// Bring the candidate to the same NFKC form the storage layer
		// applied at set-time, so the new verifier lines up with the
		// verifier a SCRAM-SHA-256 client proves against. Without this a
		// unicode-password account's upgrade is derived from a different
		// byte sequence than the original verifier, and the next
		// SCRAM-SHA-256 login would miss.
		let prepared = self.password_policy.login_form(password);
		// Derive outside the lock: 600000 PBKDF2 rounds must not stall
		// every other reader of the store.
		let Some(fresh) = ScramStored::with_fresh_salt(prepared.as_ref()) else {
			return;
		};
		// Take the cross-process `flock`, re-read the file, and only
		// commit the new verifier when the freshly-loaded row is still
		// below the current iteration count. A concurrent login may
		// have already rewritten the row; the first writer wins, the
		// second observes the post-write iteration count and skips
		// silently. The "already upgraded" branch and the "account no
		// longer here" branch both surface as `StoreError::Invalid`,
		// which the caller matches for the silent-skip outcome;
		// `Io` and other real failures fall through to the
		// `tracing::warn` path.
		let result = self.mutate_store(|state| {
			match state
				.accounts
				.iter_mut()
				.find(|existing| existing.name == account)
			{
				Some(row)
					if row.scram.as_ref().is_some_and(|stored| {
						stored.iterations < crate::smtp::scram::iterations::current()
					}) =>
				{
					row.scram = Some(fresh);
					Ok(())
				}
				_ => Err(super::StoreError::Invalid(
					"scram upgrade: no change".into(),
				)),
			}
		});
		match result {
			Ok(()) => {}
			// The "no upgrade needed" path comes back through the
			// sentinel: a concurrent login may already have moved the
			// row to the current iteration count, or the account may
			// have been deleted between the unlock check and the
			// on-disk read. Silently succeed in both cases; nothing to
			// write, nothing to log.
			Err(super::StoreError::Invalid(_)) => {}
			Err(super::StoreError::Io(error)) => {
				tracing::warn!(
					target: "epistle::auth",
					event = "scram.upgrade.failed",
					account = %crate::log_id::account(account),
					error = %error,
					"could not rewrite low-iteration SCRAM verifier"
				);
			}
			Err(other) => {
				tracing::warn!(
					target: "epistle::auth",
					event = "scram.upgrade.failed",
					account = %crate::log_id::account(account),
					error = %other,
					"could not rewrite low-iteration SCRAM verifier"
				);
			}
		}
	}
}

#[cfg(test)]
mod tests;

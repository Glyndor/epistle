//! Per-account app passwords: secondary mail credentials for IMAP/SMTP.
//!
//! An app password lets a client authenticate to a mail account without the
//! primary password — handy for a device whose secret you may want to revoke in
//! isolation. Each carries a human `label`, an argon2id PHC hash of the secret
//! (never the secret itself), an optional `expires_at` (epoch seconds) and an
//! optional single-CIDR `ip_cidr` allowlist. They persist to
//! `<data_dir>/app_passwords.toml`, mirroring how dynamic accounts persist in
//! [`super`].
//!
//! Verification is fail-closed: an app password authenticates only when the
//! argon2id hash verifies AND it is unexpired AND (no `ip_cidr`, or the client
//! IP is inside it). Anything malformed or missing is a rejection, never an
//! allow.
//!
//! [`super`]: super::AccountStore

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Protocol;
use crate::storage::locked::{EditError, edit_and_commit};
use crate::storage::unparsable::{toml_place, unparsable};

use super::StoreError;

mod backfill;
pub mod last_use;
pub mod protocols;
mod selected;

/// One app password as listed: label, created-at, expiry, IP CIDR and the
/// `save_sent` override.
pub type AppPasswordRow = (String, String, Option<u64>, Option<String>, Option<bool>);

/// One app password as persisted in `app_passwords.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]

pub struct AppPassword {
	/// Human-readable label identifying the credential (e.g. "iphone").
	pub label: String,
	/// argon2id PHC hash of the secret. The secret is shown once at creation.
	pub hash: String,
	/// The number of this app password, which a session that signed in with
	/// it holds: it moves when the secret is rotated and stays through the
	/// rewrite of the hash after a sign-in. Absent (0) means the digest of the
	/// hash, see [`AppPassword::current_number`].
	#[serde(default, skip_serializing_if = "is_absent_number")]
	pub number: u64,
	/// The number it had before its secret was last rotated, by which the
	/// record of its last use is carried to the new one. Absent (0) for one
	/// never rotated.
	#[serde(default, skip_serializing_if = "is_absent_number")]
	pub rotated_from: u64,
	/// Expiry as epoch seconds; `None` never expires.
	#[serde(default)]
	pub expires_at: Option<u64>,
	/// Single-CIDR allowlist (`203.0.113.0/24` or a bare IP); `None` allows any.
	#[serde(default)]
	pub ip_cidr: Option<String>,
	/// Whether messages sent through this app password are saved to the
	/// account's `Sent` folder. `None` (the default and the value on
	/// `app_passwords.toml` files written before the field existed) defers
	/// to the account-wide setting: the account setting wins when the
	/// app password does not override it. An explicit `Some(false)` here
	/// disables the save for this credential even if the account has it
	/// on (a phone whose mail app is read-only, a relay that should not
	/// pollute Sent).
	#[serde(default)]
	pub save_sent: Option<bool>,
	/// The identifier the account held when the credential was made, written
	/// beside the account name its table is keyed by. Absent for a credential
	/// made before the identifier existed, for an account that has none and
	/// for an account of an external directory. A release that does not know
	/// the field ignores it, so a rollback still reads the file.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "crate::directory_store::lenient_id"
	)]
	pub account_id: Option<crate::directory_store::AccountId>,
	/// The protocols the credential opens, among those the account may use.
	/// `None` is all of them. A release that does not know the field ignores
	/// it and opens all of them.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub protocols: Option<Vec<Protocol>>,
	/// Epoch seconds the credential was made at. Absent for one made before
	/// it was recorded.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub created_at: Option<u64>,
}

impl AppPassword {
	/// The number this app password is known by: its stored number, or the
	/// digest of its hash while none is stored.
	pub fn current_number(&self) -> u64 {
		match self.number {
			0 => super::credential_reset::digest_mark(&self.hash),
			stored => stored,
		}
	}
}

/// Whether a stored app password number is the absent one, which is not
/// written.
fn is_absent_number(number: &u64) -> bool {
	*number == 0
}

impl AppPassword {
	/// Whether this app password admits `password` from `client_ip` at `now`
	/// (epoch seconds). Fail-closed on every branch: a malformed CIDR rejects;
	/// a CIDR with no client IP rejects (we cannot prove the IP is permitted).
	/// The argon2id verification runs first and unconditionally so the
	/// expiry/IP checks do not become a faster-rejection timing oracle.
	///
	/// `policy` decides whether `password` is NFKC-normalised before the
	/// argon2id verification. App passwords are random URL-safe base64
	/// generated by the CLI; the policy's prepare is a no-op even when
	/// unicode passwords are enabled, but the call is still applied so a
	/// future operator-provided app secret stays under the same rule.
	pub fn admits(
		&self,
		password: &str,
		policy: &crate::password::Policy,
		client_ip: Option<IpAddr>,
		now: u64,
	) -> bool {
		let prepared = policy.login_form(password);
		let hash_ok = crate::smtp::auth::verify_password(&self.hash, prepared.as_ref());
		let time_ok = self.expires_at.is_none_or(|expiry| now < expiry);
		let ip_ok = match &self.ip_cidr {
			None => true,
			Some(spec) => match (crate::cidr::Cidr::parse(spec), client_ip) {
				(Some(cidr), Some(ip)) => cidr.contains(ip),
				// A configured allowlist with an unparseable spec or an unknown
				// client IP cannot be satisfied: reject.
				_ => false,
			},
		};
		hash_ok && time_ok && ip_ok
	}

	/// Whether the credential's own list holds `protocol`. The account's list
	/// is asked apart from this.
	pub fn opens(&self, protocol: Protocol) -> bool {
		self.protocols
			.as_ref()
			.is_none_or(|list| list.contains(&protocol))
	}
}

/// The TOML document: account name → its app passwords.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct AppPasswordFile {
	/// `[accounts.<name>]` tables, each a list under `passwords`.
	#[serde(default)]
	pub(crate) accounts: HashMap<String, AccountEntry>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct AccountEntry {
	#[serde(default)]
	pub(crate) passwords: Vec<AppPassword>,
}

/// Filesystem-backed store of per-account app passwords.
pub struct AppPasswordStore {
	path: PathBuf,
	accounts: HashMap<String, Vec<AppPassword>>,
}

impl AppPasswordStore {
	/// Open (loading if present) the store under `data_dir`. A missing file is
	/// an empty store.
	pub fn open(data_dir: &Path) -> Result<Self, StoreError> {
		let path = data_dir.join("app_passwords.toml");
		let file: AppPasswordFile = match std::fs::read_to_string(&path) {
			Ok(text) => toml::from_str(&text).map_err(|error| {
				StoreError::Invalid(unparsable("app_passwords.toml", toml_place(&text, &error)))
			})?,
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
				AppPasswordFile::default()
			}
			Err(error) => return Err(error.into()),
		};
		let accounts = file
			.accounts
			.into_iter()
			.map(|(name, entry)| (name.to_ascii_lowercase(), entry.passwords))
			.collect();
		Ok(AppPasswordStore { path, accounts })
	}

	/// The app passwords for one account (lowercased lookup), or an empty slice.
	pub fn for_account(&self, account: &str) -> &[AppPassword] {
		self.accounts
			.get(&account.to_ascii_lowercase())
			.map(Vec::as_slice)
			.unwrap_or(&[])
	}

	/// [`Self::for_account`] without the app passwords of an earlier holder of
	/// the name: one whose `account_id` differs from `current`, the identifier
	/// the account holds now, is left out. With no `current` every app
	/// password of the name is kept.
	pub fn for_account_held(
		&self,
		account: &str,
		current: Option<crate::directory_store::AccountId>,
	) -> Vec<&AppPassword> {
		self.for_account(account)
			.iter()
			.filter(|app| crate::directory_store::same_holder(app.account_id, current))
			.collect()
	}

	/// Every `(account, app_password)` pair, for attaching to the directory.
	pub fn entries(&self) -> impl Iterator<Item = (String, AppPassword)> + '_ {
		self.accounts.iter().flat_map(|(account, passwords)| {
			passwords
				.iter()
				.map(move |password| (account.clone(), password.clone()))
		})
	}

	/// Add an app password for an account (the account is lowercased). The hash
	/// must already be argon2id; the caller generated and showed the secret.
	pub fn add(&mut self, account: &str, password: AppPassword) -> Result<(), StoreError> {
		self.add_within(account, password, None)
	}

	/// [`Self::add`] that also refuses when the account already holds as many
	/// app passwords as its cap allows. The count and the insert are one step
	/// under the file's lock, so racing creations admit exactly the cap.
	pub fn add_within(
		&mut self,
		account: &str,
		password: AppPassword,
		gate: Option<&crate::limits::Gate>,
	) -> Result<(), StoreError> {
		self.add_within_and_commit(account, password, gate, |_| {})
	}

	/// [`add_within`] that also hands the post-write entries to `commit`
	/// while the file's lock is still held.
	///
	/// A caller whose in-memory mirror is shared between threads — the
	/// server's [`super::AccountStore`] — replaces it there: replacing it
	/// after the lock is released would let a second writer commit and
	/// refresh in between, and the first writer's late refresh would roll
	/// the mirror back to the older state.
	pub(crate) fn add_within_and_commit(
		&mut self,
		account: &str,
		password: AppPassword,
		gate: Option<&crate::limits::Gate>,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<(), StoreError> {
		if let Some(spec) = &password.ip_cidr
			&& crate::cidr::Cidr::parse(spec).is_none()
		{
			return Err(StoreError::Invalid(crate::cidr::Cidr::refusal(spec)));
		}
		if password.protocols.as_ref().is_some_and(Vec::is_empty) {
			return Err(StoreError::Invalid(
				"the protocol list is empty".to_string(),
			));
		}
		let account = account.to_ascii_lowercase();
		self.edit_committed(
			|state| -> Result<(), StoreError> {
				let list = &mut state.accounts.entry(account.clone()).or_default().passwords;
				if list.iter().any(|existing| existing.label == password.label) {
					return Err(StoreError::Duplicate(password.label.clone()));
				}
				if let Some(gate) = gate {
					gate.admit(crate::limits::Kind::AppPasswords, list.len())
						.map_err(StoreError::Capped)?;
				}
				list.push(password.clone());
				Ok(())
			},
			commit,
		)
	}

	/// Remove an account's app password by label. `NotFound` if absent.
	pub fn remove(&mut self, account: &str, label: &str) -> Result<(), StoreError> {
		self.remove_and_commit(account, label, |_| {})
	}

	/// [`Self::remove`] that also hands the post-write entries to `commit`
	/// while the file's lock is still held, like
	/// [`Self::add_within_and_commit`].
	pub(crate) fn remove_and_commit(
		&mut self,
		account: &str,
		label: &str,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<(), StoreError> {
		let account = account.to_ascii_lowercase();
		let label = label.to_string();
		self.edit_committed(
			|state| {
				let entry = state
					.accounts
					.get_mut(&account)
					.ok_or_else(|| StoreError::NotFound(format!("{account}/{label}")))?;
				let before = entry.passwords.len();
				entry.passwords.retain(|existing| existing.label != label);
				if entry.passwords.len() == before {
					return Err(StoreError::NotFound(format!("{account}/{label}")));
				}
				Ok(())
			},
			commit,
		)
	}

	/// Apply `change` to the stored file under the sibling lock and refresh
	/// the in-memory mirror from what was written.
	fn update(
		&mut self,
		change: impl FnOnce(&mut AppPasswordFile) -> Result<(), StoreError>,
	) -> Result<(), StoreError> {
		self.edit_committed(change, |_| {})
	}

	/// Replace the hash of an app password with `fresh` when it still holds
	/// `verified`, the hash a sign-in just checked. Anything else (the
	/// secret was rotated, the credential removed) is `Invalid`/`NotFound`
	/// and writes nothing. `commit` sees the post-write entries under the
	/// file's lock, like [`Self::add_within_and_commit`].
	pub(crate) fn rehash_and_commit(
		&mut self,
		account: &str,
		label: &str,
		verified: &str,
		fresh: String,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<(), StoreError> {
		let account = account.to_ascii_lowercase();
		self.edit_committed(
			|state| {
				let app = find_mut(state, &account, label)?;
				if app.hash != verified {
					return Err(StoreError::Invalid("app password rehash: no change".into()));
				}
				// The number is fixed before the hash moves, so the session that
				// signed in with this app password keeps it.
				app.number = app.current_number();
				app.hash = fresh;
				Ok(())
			},
			commit,
		)
	}

	/// Drop every app password for `account` (case-insensitive). Returns
	/// the number that were removed; persists once at the end. Idempotent:
	/// a missing account returns `Ok(0)` without rewriting the file. Used
	/// by [`crate::directory_store::removal::remove_account`] to clear the
	/// account's whole footprint in a single pass.
	pub fn remove_account(&mut self, account: &str) -> Result<u32, StoreError> {
		self.remove_account_and_commit(account, |_| {})
	}

	/// [`remove_account`] that also hands the post-write entries to
	/// `commit` while the file's lock is still held, like
	/// [`Self::add_within_and_commit`].
	pub(crate) fn remove_account_and_commit(
		&mut self,
		account: &str,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<u32, StoreError> {
		let account = account.to_ascii_lowercase();
		// The `edit` helper's closure returns `Result<(), _>`, so we
		// capture the count in a local and surface it through the
		// `Option<u32>` after the lock releases.
		let mut removed: Option<u32> = None;
		self.edit_committed(
			|state: &mut AppPasswordFile| -> Result<(), StoreError> {
				match state.accounts.remove(&account) {
					Some(entry) => removed = Some(entry.passwords.len() as u32),
					None => removed = Some(0),
				}
				Ok(())
			},
			commit,
		)?;
		Ok(removed.unwrap_or(0))
	}

	/// Apply `change` to the stored file under the sibling lock, write it,
	/// and refresh the mirrors from what was written — all of it before
	/// the lock is released.
	///
	/// The in-memory mirror is refreshed from the post-write state, so a
	/// sibling process's previous write is visible on the next read
	/// without the file watcher running. The refresh happens under the
	/// lock, like the account store's [`super::AccountStore`] does for
	/// `accounts.toml`: a mirror replaced after the lock is released lets
	/// a second writer commit and refresh in between, and the first
	/// writer's late refresh rolls the mirror back to the older state.
	fn edit_committed(
		&mut self,
		change: impl FnOnce(&mut AppPasswordFile) -> Result<(), StoreError>,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<(), StoreError> {
		// The whole-file rewrite goes through `locked::edit_and_commit` so
		// a CLI `epistle app-password add` and a server `add` running in
		// parallel both reach disk: each takes the sibling lock,
		// re-reads, mutates the fresh state, and writes atomically.
		let path = self.path.clone();
		edit_and_commit(
			&path,
			|text| {
				toml::from_str::<AppPasswordFile>(text).map_err(|error| {
					std::io::Error::new(
						std::io::ErrorKind::InvalidData,
						unparsable("app_passwords.toml", toml_place(text, &error)),
					)
				})
			},
			|state| {
				toml::to_string_pretty(state).map_err(|error| {
					std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
				})
			},
			AppPasswordFile::default,
			change,
			|state: AppPasswordFile| {
				let entries = entries_of(state);
				self.replace_accounts(&entries);
				commit(&entries);
				// After `commit`: the records of a renamed or rotated
				// credential are carried to it, and those of a removed one go.
				if let Some(data_dir) = path.parent() {
					last_use::settle(data_dir, &entries);
				}
			},
		)
		.map_err(|error| match error {
			EditError::Io(io) => StoreError::Io(io),
			EditError::Mutate(store) => store,
		})
	}

	/// Replace this store's mirror with `entries`.
	fn replace_accounts(&mut self, entries: &[(String, AppPassword)]) {
		self.accounts.clear();
		for (account, password) in entries {
			self.accounts
				.entry(account.clone())
				.or_default()
				.push(password.clone());
		}
	}

	/// Every `(account, label, expires_at, ip_cidr, save_sent)` for
	/// listing. Secrets and hashes are never exposed. `save_sent` is
	/// `Some(true)`/`Some(false)` when the credential carries an
	/// explicit override, `None` when it defers to the account-wide
	/// setting.
	pub fn list(&self) -> Vec<AppPasswordRow> {
		self.list_held(|_| None)
	}

	/// [`Self::list`] without the app passwords of an earlier holder of their
	/// account's name: one whose `account_id` differs from the identifier
	/// `current` gives for its account is not listed.
	pub fn list_held(
		&self,
		current: impl Fn(&str) -> Option<crate::directory_store::AccountId>,
	) -> Vec<AppPasswordRow> {
		let mut rows: Vec<_> = self
			.accounts
			.iter()
			.flat_map(|(account, passwords)| {
				let held = current(account);
				passwords
					.iter()
					.filter(move |password| {
						crate::directory_store::same_holder(password.account_id, held)
					})
					.map(move |password| {
						(
							account.clone(),
							password.label.clone(),
							password.expires_at,
							password.ip_cidr.clone(),
							password.save_sent,
						)
					})
			})
			.collect();
		rows.sort();
		rows
	}
}

/// The `(account, password)` pairs a file state holds, in the shape the
/// directory wants them: the account name lowercased, one pair per
/// credential.
fn entries_of(state: AppPasswordFile) -> Vec<(String, AppPassword)> {
	state
		.accounts
		.into_iter()
		.flat_map(|(name, entry)| {
			entry
				.passwords
				.into_iter()
				.map(move |password| (name.to_ascii_lowercase(), password))
		})
		.collect()
}

/// The app password `label` of `account` in `state`, or `NotFound`.
fn find_mut<'a>(
	state: &'a mut AppPasswordFile,
	account: &str,
	label: &str,
) -> Result<&'a mut AppPassword, StoreError> {
	state
		.accounts
		.get_mut(account)
		.and_then(|entry| entry.passwords.iter_mut().find(|app| app.label == label))
		.ok_or_else(|| StoreError::NotFound(format!("{account}/{label}")))
}

/// Compatibility for the legacy non-helper `persist()` call site that
/// other crates may still link to through `add`/`remove`/`remove_account`
/// after a rewrite: every mutation now routes through the locked
/// helper, so `persist` is a thin shim. Kept on the type as
/// `pub(crate)` so the rest of the crate can keep a stable call site.
#[allow(dead_code)]
impl AppPasswordStore {
	pub(crate) fn persist(&self) -> Result<(), StoreError> {
		Ok(())
	}
}

#[cfg(test)]
mod tests;

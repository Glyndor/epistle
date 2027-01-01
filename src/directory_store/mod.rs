//! Runtime account store and the hot-reloadable directory handle.
//!
//! Static accounts come from the config file and never change at runtime;
//! dynamic accounts live in `<data_dir>/accounts.toml`, managed through the
//! API. The effective directory is rebuilt and swapped on every mutation.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::config::Account;
use crate::directory_store::aliases::AliasStore;
use crate::password::Policy;
use crate::smtp::directory::Directory;
use crate::util::address_reason;

pub mod app_passwords;
pub use app_passwords::{AppPassword, AppPasswordStore};

pub mod aliases;
pub mod masked;
mod names;
pub(crate) use names::{validate_name, validate_new_name};
use names::{warn_case_duplicates, with_safe_names};
mod account_views;
pub use account_views::HeldAccounts;
pub(crate) use account_views::Holder;
mod app_passwords_api;
mod masked_api;
mod reload_api;
pub use masked::{MaskedAddress, MaskedAddressStore, MaskedAddressView};

pub mod public_keys;
pub mod removal;
pub mod trace;
pub use removal::{QueuePolicy, Removed, remove_account, remove_account_if, remove_account_on};

pub mod sql;
pub use sql::{SqlAccount, load_sql_accounts};

pub mod ldap;
pub use ldap::{LdapAccount, LdapAuthenticator, LdapBusy, load_ldap_accounts};

/// The file that holds the dynamic accounts, under the data directory.
const DYNAMIC_FILE: &str = "accounts.toml";

mod account;
mod account_id;
pub(crate) use account_id::folder as account_folder;
pub(crate) use account_id::layout as account_layout;
pub(crate) use account_id::lenient as lenient_id;
pub(crate) use account_id::sql_account_ids;
pub use account_id::{
	AccountId, IdMatch, IdSummary, WireRefusal, WireTarget, current_id, marker_id, same_holder,
	same_owner, stored_id, wire_id,
};
mod address_edit;
mod build;
mod builders;
pub use account::DynamicAccount;
mod error;
pub use error::StoreError;
mod handle;
pub use handle::DirectoryHandle;
mod hosted;
pub use hosted::HostedDomains;
mod rebuild;
mod rules;
mod store_debug;

mod forward_catch_all_mutators;
mod mutators;
mod on_disk;
pub use on_disk::dynamic_addresses_on_disk;
pub mod scram_upgrade;

mod password_policy_settings;
mod scram_settings;
mod second_factor;
pub use second_factor::{FILE_NAME as SECOND_FACTOR_FILE, FactorLedger};
pub(crate) use second_factor::{
	LOW_RECOVERY_CODES, NewCodes, WRITTEN as RECOVERY_CODE_LEN, issue as issue_recovery_codes,
	split_recovery_code,
};
mod set_totp;
mod sign_out;
mod switches;
pub use switches::Switch;

/// Watcher that reloads the dynamic stores when a sibling process
/// (the CLI) writes them out of band. See [`file_watcher::FileWatcher`].
pub mod file_watcher;
pub use file_watcher::{ApiKeyReloader, FileWatcher, reload_fingerprint};
/// What the file watcher publishes for the CLI to wait on. See
/// [`reload_status`].
pub mod reload_status;
pub use reload_status::{
	ReloadStatus, ReloadWait, WaitError, read_reload_status, remove_reload_status, wait_for_reload,
};

mod collisions;
mod credential_fingerprint;
pub mod credential_reset;
pub use credential_reset::{CredentialReset, NewPassword, ResetTarget};

/// The changes one request makes to a dynamic account, written together by
/// [`AccountStore::change_account_if`]. A field that is `None` is left as it
/// is.
#[derive(Debug, Default)]
pub struct AccountChanges {
	/// Whether the account is administratively disabled.
	pub disabled: Option<bool>,
	/// A new password.
	pub password: Option<NewPassword>,
	/// A new display name, as the client sent it; empty clears it.
	pub display_name: Option<String>,
}
pub mod display_name;
mod limits;
mod mutate_store;
mod password_rehash;
mod sign_ins;
pub use password_rehash::Rehashed;
mod normalize;
pub use normalize::account_name;

/// Hook the directory calls back into when a cleartext authentication
/// succeeds against a dynamic account whose stored SCRAM verifier is below
/// the current iteration constant. See [`crate::directory_store::scram_upgrade`]
/// for the trait + no-op default + store impl; this file only re-exports
/// them so `mod.rs` stays under the per-file code-line budget.
pub use crate::directory_store::scram_upgrade::{NoopScramUpgrader, ScramUpgrader};

#[derive(Debug, Default, Serialize, Deserialize)]
struct DynamicFile {
	#[serde(default)]
	accounts: Vec<DynamicAccount>,
	/// The accounts being removed, by name, with the token of the removal
	/// that holds each: see [`removal::reservation`].
	#[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
	removals: std::collections::BTreeMap<String, String>,
}

/// The mutable account store: static accounts + persisted dynamic ones.
pub struct AccountStore {
	path: PathBuf,
	/// The hosted domains, their aliases and switches. Replaced when the
	/// domain state file is reloaded ([`AccountStore::reload_domains`]).
	hosted: RwLock<hosted::HostedDomains>,
	static_accounts: Vec<Account>,
	/// Multi-target aliases: the configuration file's, or the alias state
	/// file's once it exists. Replaced when that file is reloaded
	/// ([`AccountStore::reload_aliases`]).
	aliases: RwLock<Vec<crate::config::Alias>>,
	/// App passwords (secondary mail credentials) keyed by account; the
	/// in-memory mirror of `app_passwords.toml`. Mutators keep disk and
	/// memory in sync, so a removal takes effect on the next rebuild
	/// without a server restart.
	app_passwords: RwLock<Vec<(String, AppPassword)>>,
	/// Writes when each app password was last used.
	app_use: Arc<app_passwords::last_use::UseRecorder>,
	dynamic: RwLock<Vec<DynamicAccount>>,
	/// The identifier of each static account, from the registry. Filled when
	/// the store opens and again by [`AccountStore::assign_account_ids`].
	static_ids: RwLock<std::collections::HashMap<String, AccountId>>,
	/// Whether this store tells [`crate::log_id`] which identifier each account
	/// holds. Only the store that runs [`AccountStore::assign_account_ids`] in a
	/// process whose pseudonym key is open does (the server's), so a store a
	/// command or a test opens beside it never replaces what it published.
	publishes_ids: std::sync::atomic::AtomicBool,
	/// Whether this store holds the account folder links of the process to the
	/// identifiers of its accounts. Set by [`AccountStore::hold_links`].
	holds_links: std::sync::atomic::AtomicBool,
	/// The identifier of each account of the SQL and LDAP directories, from
	/// `account-ids-external.toml`. Filled by the loads of those directories
	/// once [`AccountStore::assign_account_ids`] has run.
	external_ids: RwLock<account_id::ExternalIds>,
	/// Whether the loads of the SQL and LDAP directories settle identifiers.
	/// Set by [`AccountStore::assign_account_ids`], so a store a command or a
	/// test opens never writes the registry of the external directories.
	keeps_external_ids: std::sync::atomic::AtomicBool,
	/// Set when [`AccountStore::accounts_with_ids`] may lack an account.
	ids_incomplete: std::sync::atomic::AtomicBool,
	/// Accounts loaded from the SQL directory backend, refreshed periodically.
	/// Static config and dynamic accounts take precedence over these on a name
	/// or address conflict.
	sql_accounts: RwLock<Vec<SqlAccount>>,
	/// Accounts loaded from the LDAP directory backend, refreshed periodically.
	/// Lowest precedence: static, dynamic and SQL accounts all win on conflict.
	ldap_accounts: RwLock<Vec<LdapAccount>>,
	/// Live LDAP authenticator (a worker thread), shared into every rebuilt
	/// directory so per-request binds work after a refresh.
	ldap_auth: Option<Arc<LdapAuthenticator>>,
	/// Per-account masked email addresses, persisted to `masked.json`.
	/// Wrapped in `Arc<RwLock<_>>` so the API can share the same handle and
	/// mutate without going through `AccountStore`'s mutators.
	masked: Arc<RwLock<MaskedAddressStore>>,
	aliases_disabled: Arc<RwLock<AliasStore>>,
	/// The caps on addresses, credentials and message sizes. Inert until
	/// [`AccountStore::with_limits`] attaches the configuration's.
	limits: Arc<crate::limits::Limits>,
	/// Shared ban store consulted before any password hashing and updated
	/// on every authentication outcome. Threaded into every rebuilt
	/// directory by [`AccountStore::with_ban_store`]. `None` in deployments
	/// without `[database]`; the per-connection three-strikes counters are
	/// the only defence on those.
	ban_store: Option<Arc<dyn crate::antispam::bans::BanStore>>,
	/// Shared metrics handle for the audit counters
	/// (`auth_login_succeeded` / `auth_login_failed`). Threaded into every
	/// rebuilt directory via [`AccountStore::with_metrics`] so the SMTP,
	/// IMAP, ManageSieve, WebDAV, API and OAuth paths bump the same counters.
	/// `None` in unit tests that do not exercise the counters — the
	/// directory still emits the structured tracing event regardless.
	metrics: Option<Arc<crate::metrics::Metrics>>,
	/// Callback wired into every rebuilt directory to upgrade a dynamic
	/// account's SCRAM verifier when its stored iteration count is below
	/// the current constant. Set by the `serve` builder with an
	/// `Arc<Self>` so the directory's upgrade writes round-trip to the
	/// store; left as a no-op until then so unit tests that build a store
	/// without a runtime never observe a real write.
	scram_upgrader: Arc<dyn ScramUpgrader>,
	/// Whether SCRAM-SHA-256 derivation/storage is enabled (the `[auth] scram`
	/// knob). `true` is the historical default: account-create and
	/// password-change paths derive a verifier and store it; the SCRAM
	/// upgrade path is a no-op when an account has none. `false` skips
	/// derivation entirely; the next password change of an account that
	/// already has a verifier drops it because the mutator passes `None`.
	scram_enabled: bool,
	/// Runtime password policy (default `ASCII_ONLY`; production wiring
	/// sets it from `[auth] unicode_passwords` via `with_password_policy`).
	password_policy: Policy,
	/// At-rest encryption for the TOTP secret (see
	/// `src/directory_store/set_totp/mod.rs`).
	crypto: crate::storage::MessageCrypto,
	handle: DirectoryHandle,
	/// The lock that serializes the directory rebuilds. It is held from
	/// the build to the swap, so a directory built before another one can
	/// never replace it: the directory in memory is always the one built
	/// last. See [`AccountStore::rebuild_directory`].
	directory_lock: std::sync::Mutex<()>,
	/// The pause a test puts between the build and the swap, so it can
	/// hold a rebuild there while another thread writes.
	#[cfg(test)]
	build_pause: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
	/// The permit a test waits for when a rebuild had to wait for the
	/// directory lock.
	#[cfg(test)]
	directory_events: Arc<tokio::sync::Semaphore>,
}

impl AccountStore {
	/// The hot-reloadable handle shared with servers and delivery.
	pub fn handle(&self) -> DirectoryHandle {
		self.handle.clone()
	}

	/// The absolute path of the on-disk accounts file the store
	/// mutates. The CLI uses it to know which file to wait on after
	/// a mutator returns.
	pub fn store_path(&self) -> &Path {
		&self.path
	}

	/// The checks `add` runs that do not depend on the accounts already
	/// on disk: a valid name, at least one address, and every address
	/// in a configured domain. The CLI calls this before it reads the
	/// password, so nobody types one for a name or address that cannot
	/// be created. The input is normalized the way `add` normalizes it,
	/// so both refuse the same input with the same error; the checks
	/// against existing accounts still run inside [`AccountStore::add`]
	/// under the lock.
	pub fn validate_for_add(&self, name: &str, addresses: &[String]) -> Result<(), StoreError> {
		let mut account = DynamicAccount {
			name: normalize::account_name(name),
			addresses: addresses.to_vec(),
			..DynamicAccount::default()
		};
		normalize::account(&mut account);
		validate_new_name(&account.name)?;
		self.check_name_and_addresses(&account)
	}

	/// The part of [`AccountStore::validate_for_add`] that `add` repeats
	/// under the lock.
	fn check_name_and_addresses(&self, account: &DynamicAccount) -> Result<(), StoreError> {
		validate_name(&account.name)?;
		if account.addresses.is_empty() {
			return Err(StoreError::Invalid("addresses must not be empty".into()));
		}
		for raw in &account.addresses {
			let address = address_reason::parse(raw).map_err(StoreError::Invalid)?;
			if !self.hosts_on_disk(address.domain())? {
				return Err(StoreError::Invalid(address_reason::not_handled(
					address.domain(),
				)));
			}
		}
		Ok(())
	}

	/// Replace a dynamic account in place, preserving its position in the
	/// on-disk list. Used by SCIM `PUT` (which is "replace the whole user"
	/// in SCIM terms) without churning the file. `NotFound` if no
	/// dynamic account carries `name`. An address the account does not
	/// already hold gets the checks `add` runs: `Invalid` outside the
	/// served domains, `Duplicate` when another account, a static alias or
	/// a masked address already routes it. The password, the SCRAM verifier,
	/// the TOTP secret and a pending reset are the stored ones, whatever
	/// `replacement` holds; `new_password` replaces the password in the same
	/// write.
	pub fn replace_account(
		&self,
		name: &str,
		replacement: DynamicAccount,
		new_password: Option<NewPassword>,
	) -> Result<(), StoreError> {
		self.replace_account_if(name, new_password, |_| Some(replacement))?;
		Ok(())
	}

	/// [`replace_account`](Self::replace_account) for a replacement made from
	/// the account as it is: `replace` is given the stored account under the
	/// store's lock, so what it keeps cannot be older than the write. `None`
	/// refuses, and answers like an account that does not exist. Returns the
	/// account as it was just before the write.
	pub fn replace_account_if(
		&self,
		name: &str,
		new_password: Option<NewPassword>,
		replace: impl FnOnce(&DynamicAccount) -> Option<DynamicAccount>,
	) -> Result<DynamicAccount, StoreError> {
		let mut previous = None;
		self.mutate_store_hosted(|state| {
			let slot = state
				.accounts
				.iter()
				.position(|existing| existing.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			let mut fresh = replace(&state.accounts[slot])
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			fresh.name = name.to_string();
			// The identifier is the account's, not the replacement's.
			fresh.id = state.accounts[slot].id;
			credential_reset::carry(&state.accounts[slot], &mut fresh, new_password);
			normalize::account(&mut fresh);
			// A name the account already has stays: refusing it here would
			// refuse every other change to the account.
			if fresh.display_name != state.accounts[slot].display_name {
				fresh.display_name = display_name::stored(fresh.display_name.as_deref())?;
			}
			// The same checks `add` runs, except for an address the account
			// already holds: a replacement that keeps it is not claiming it.
			let held: Vec<String> = state.accounts[slot]
				.addresses
				.iter()
				.map(|own| crate::util::address::normalize(own))
				.collect();
			let mut claimed = fresh.clone();
			claimed.addresses.retain(|raw| !held.contains(raw));
			if fresh.addresses.is_empty() || !claimed.addresses.is_empty() {
				self.check_name_and_addresses(&claimed)?;
			}
			for raw in &claimed.addresses {
				if let Some(holder) = self.address_taken(&state.accounts, Some(name), raw) {
					return Err(StoreError::Duplicate(holder));
				}
			}
			// A replacement that keeps or drops addresses is never refused for
			// a cap the account is already over; one that claims a new
			// address must fit.
			if !claimed.addresses.is_empty() {
				self.admit_addresses(name, &claimed.addresses, fresh.addresses.len())?;
			}
			// A tenant the account does not already count against takes a
			// place there, so the tenant's cap on accounts is counted here,
			// under the lock, over the accounts the file holds now.
			self.admit_tenant_account_move(
				&state.accounts[slot].addresses,
				&fresh.addresses,
				self.static_accounts
					.iter()
					.map(|fixed| fixed.addresses.as_slice())
					.chain(
						state
							.accounts
							.iter()
							.map(|dynamic| dynamic.addresses.as_slice()),
					),
			)?;
			previous = Some(std::mem::replace(&mut state.accounts[slot], fresh));
			Ok(())
		})?;
		Ok(previous.expect("closure ran"))
	}

	fn build_directory(&self) -> Directory {
		let dynamic = self.dynamic.read().expect("store lock");
		let sql = self.sql_accounts.read().expect("store lock");
		let ldap = self.ldap_accounts.read().expect("store lock");
		let address_accounts =
			build::address_accounts(&ldap, &sql, &self.static_accounts, &dynamic);
		let allowed_protocols =
			build::allowed_protocols(&self.static_accounts, &dynamic).collect::<Vec<_>>();
		let hashes = build::password_hashes(&sql, &self.static_accounts, &dynamic);
		let catch_all = build::catch_all(&self.static_accounts, &dynamic);
		let scram = build::scram(&dynamic);
		let totp = build::totp(&dynamic, &self.crypto);
		// Disabled accounts are passed through to the directory as a name
		// set so `authenticate_local` can reject them before any password
		// work runs. The set rebuilds on every directory swap, mirroring
		// how totp, scram and quotas are wired.
		let disabled = build::disabled(&dynamic);
		let (send_off, receive_off) = build::switches_off(&self.static_accounts, &dynamic);
		// Quotas feed into the directory as (name, bytes) pairs. Static
		// chains first so a dynamic quota can overwrite a static one when
		// the names collide (the directory's HashMap keeps the last writer,
		// mirroring how addresses and password hashes merge).
		let account_quotas = self
			.static_accounts
			.iter()
			.filter_map(|account| {
				account
					.quota_bytes
					.map(|bytes| (account.name.clone(), bytes))
			})
			.chain(build::quota_bytes(&dynamic));
		// Per-account `save_sent` overrides are dynamic-only (static
		// accounts do not carry the field today; the operator can edit
		// `mail.toml` to disable saving if the static-account default is
		// ever added). The map omits accounts whose setting is `None`,
		// so the saver falls back to the default ("on").
		let save_sent = build::save_sent(&dynamic);
		let forwards = build::forwards(&self.static_accounts, &dynamic);
		let display_names = build::display_names(&self.static_accounts, &dynamic);
		let disabled_lock = self.aliases_disabled.read().expect("aliases lock");
		let held = self.aliases.read().expect("aliases lock");
		let aliases = held.iter().map(|alias| {
			(
				alias.address.clone(),
				crate::smtp::directory::AliasSpec {
					members: alias.members.clone(),
					senders: alias.senders.clone(),
					hidden: alias.hidden,
					list_id: alias.list_id.clone(),
				},
			)
		});
		let aliases = aliases.filter(|(address, _)| !disabled_lock.is_disabled(address));
		// Masked email addresses: only enabled ones feed the directory so a
		// disabled mask rejects like an unknown user and the SMTP `owns_address`
		// check stays fail-closed.
		let masked = self
			.masked
			.read()
			.expect("masked lock")
			.entries_held(|name| self.account_id_in(&dynamic, name));
		let masked_rejected = self
			.masked
			.read()
			.expect("masked lock")
			.rejected(|name| self.account_id_in(&dynamic, name));
		let hosted = self.hosted.read().expect("hosted lock").clone();
		// A static account's identifier first, so a dynamic one of the same
		// name takes its place, as the other per-account maps do.
		let account_ids = self
			.static_ids
			.read()
			.expect("store lock")
			.iter()
			.map(|(name, id)| (name.clone(), *id))
			.chain(
				dynamic
					.iter()
					.filter_map(|account| account.id.map(|id| (account.name.clone(), id))),
			)
			.collect::<Vec<_>>();
		let mut dir = Directory::new(hosted.domains, address_accounts)
			.with_password_hashes(hashes)
			.with_local_accounts(build::local_names(&sql, &self.static_accounts, &dynamic))
			.with_display_names(display_names)
			.with_account_ids(account_ids)
			.with_credential_marks(build::credential_marks(
				&ldap,
				&sql,
				&self.static_accounts,
				&dynamic,
			))
			.with_catch_all(catch_all)
			.with_domain_aliases(hosted.domain_aliases)
			.with_disabled_domains(hosted.disabled)
			.with_server_name(hosted.hostname)
			.with_send_off_domains(hosted.send_off)
			.with_scram(scram)
			.with_second_factors(totp, self.factor_ledger())
			.with_disabled(disabled)
			.with_credential_reset(credential_reset::names(&dynamic))
			.with_switches(send_off, receive_off)
			.with_rules(rules::account_rules(&dynamic), rules::alias_rules(&held))
			.with_account_quotas(account_quotas)
			.with_domain_quotas(hosted.domain_quotas)
			.with_domain_submission_limits(hosted.domain_submission_limits)
			.with_forwards(forwards)
			.with_save_sent(save_sent)
			.with_aliases(aliases)
			.with_app_passwords(
				self.app_passwords
					.read()
					.expect("app-passwords lock")
					.iter()
					.filter(|(name, app)| {
						same_holder(app.account_id, self.account_id_in(&dynamic, name))
					})
					.cloned(),
			)
			.with_ldap(self.ldap_auth.clone())
			.with_masked(masked)
			.with_masked_paused(self.masked.read().expect("masked lock").paused())
			.with_masked_rejected(masked_rejected)
			.with_allowed_protocols(allowed_protocols)
			.with_limits(Arc::clone(&self.limits));
		if let Some(metrics) = self.metrics.clone() {
			dir = dir.with_metrics(metrics);
		}
		if let Some(ban_store) = self.ban_store.clone() {
			dir = dir.with_ban_store(ban_store);
		}
		dir = dir.with_scram_upgrader(self.scram_upgrader.clone());
		dir = dir.with_app_use(self.app_use.clone());
		dir = dir.with_password_policy(self.password_policy);
		dir
	}
}

#[cfg(test)]
mod tests;

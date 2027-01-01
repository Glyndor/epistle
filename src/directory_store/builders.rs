//! Builder-style setters that attach configuration to a freshly opened
//! [`AccountStore`] and rebuild its directory.

use std::path::Path;
use std::sync::{Arc, RwLock};

use super::{
	Account, AccountStore, AliasStore, AppPasswordStore, DirectoryHandle, DynamicFile, LdapAccount,
	LdapAuthenticator, MaskedAddressStore, NoopScramUpgrader, Policy, ScramUpgrader, SqlAccount,
	StoreError, normalize, warn_case_duplicates, with_safe_names,
};

use crate::smtp::directory::Directory;

impl AccountStore {
	/// Load the store, merge with the static configuration and build the
	/// initial directory.
	pub fn open(
		data_dir: &Path,
		domains: Vec<String>,
		domain_aliases: std::collections::HashMap<String, String>,
		static_accounts: Vec<Account>,
	) -> Result<Self, StoreError> {
		let path = data_dir.join("accounts.toml");
		let dynamic: DynamicFile = match std::fs::read_to_string(&path) {
			Ok(text) => normalize::file(toml::from_str(&text).map_err(|error| {
				StoreError::Invalid(crate::storage::unparsable::unparsable(
					"accounts.toml",
					crate::storage::unparsable::toml_place(&text, &error),
				))
			})?),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => DynamicFile::default(),
			Err(error) => return Err(error.into()),
		};

		// App passwords are an optional sidecar; a missing file is an empty set.
		let app_passwords = RwLock::new(AppPasswordStore::open(data_dir)?.entries().collect());

		let masked = MaskedAddressStore::open(data_dir)?;
		let static_ids = RwLock::new(super::account_id::static_ids_on_disk(
			data_dir,
			&static_accounts,
		));

		let store = AccountStore {
			path,
			hosted: RwLock::new(super::HostedDomains {
				domains,
				domain_aliases,
				..super::HostedDomains::default()
			}),
			static_accounts,
			aliases: RwLock::new(Vec::new()),
			app_passwords,
			app_use: Arc::new(super::app_passwords::last_use::UseRecorder::new(data_dir)),
			dynamic: RwLock::new(dynamic.accounts),
			static_ids,
			publishes_ids: std::sync::atomic::AtomicBool::new(false),
			holds_links: std::sync::atomic::AtomicBool::new(false),
			external_ids: RwLock::default(),
			keeps_external_ids: std::sync::atomic::AtomicBool::new(false),
			ids_incomplete: std::sync::atomic::AtomicBool::new(false),
			sql_accounts: RwLock::new(Vec::new()),
			ldap_accounts: RwLock::new(Vec::new()),
			ldap_auth: None,
			masked: Arc::new(RwLock::new(masked)),
			aliases_disabled: Arc::new(RwLock::new(AliasStore::open(data_dir)?)),
			limits: Arc::default(),
			ban_store: None,
			metrics: None,
			scram_upgrader: Arc::new(NoopScramUpgrader) as Arc<dyn ScramUpgrader>,
			scram_enabled: true,
			password_policy: Policy::ASCII_ONLY,
			crypto: crate::storage::MessageCrypto::disabled(),
			handle: DirectoryHandle::new(Directory::default()),
			directory_lock: std::sync::Mutex::new(()),
			#[cfg(test)]
			build_pause: std::sync::Mutex::new(None),
			#[cfg(test)]
			directory_events: Arc::new(tokio::sync::Semaphore::new(0)),
		};
		store.rebuild_directory();
		Ok(store)
	}

	/// Name the server, so `postmaster` at it is accepted although it is not
	/// a hosted domain, and rebuild the directory.
	pub fn with_server_name(mut self, hostname: String) -> Self {
		self.hosted.get_mut().expect("hosted lock").hostname = hostname;
		self.rebuild_directory();
		self
	}

	/// Switch off hosted domains and rebuild the directory.
	pub fn with_disabled_domains(mut self, domains: Vec<String>) -> Self {
		self.hosted.get_mut().expect("hosted lock").disabled = domains;
		self.rebuild_directory();
		self
	}

	/// Set the hosted domains nobody may send as (`receive_only_domains`)
	/// and rebuild the directory.
	pub fn with_send_off_domains(mut self, domains: Vec<String>) -> Self {
		self.hosted.get_mut().expect("hosted lock").send_off = domains;
		self.rebuild_directory();
		self
	}

	/// Set the per-domain default storage quotas and rebuild the directory.
	pub fn with_domain_quotas(mut self, quotas: std::collections::HashMap<String, u64>) -> Self {
		self.hosted.get_mut().expect("hosted lock").domain_quotas = quotas;
		self.rebuild_directory();
		self
	}

	/// Set the per-domain submission rate limits (messages/min) and rebuild
	/// the directory.
	pub fn with_domain_submission_limits(
		mut self,
		limits: std::collections::HashMap<String, u32>,
	) -> Self {
		self.hosted
			.get_mut()
			.expect("hosted lock")
			.domain_submission_limits = limits;
		self.rebuild_directory();
		self
	}

	/// Set the multi-target aliases and rebuild the directory.
	pub fn with_aliases(mut self, aliases: Vec<crate::config::Alias>) -> Self {
		*self.aliases.get_mut().expect("aliases lock") = aliases;
		self.rebuild_directory();
		self
	}

	/// Seed the SQL-sourced accounts at construction and rebuild the directory
	/// (builder form, for startup wiring).
	pub fn with_sql_accounts(self, accounts: Vec<SqlAccount>) -> Self {
		self.set_sql_accounts(accounts);
		self
	}

	/// Replace the SQL-sourced accounts and rebuild the directory. Called by the
	/// background refresh task on an `Arc<AccountStore>`; static and dynamic
	/// accounts keep precedence on conflict.
	pub fn set_sql_accounts(&self, accounts: Vec<SqlAccount>) {
		let accounts = with_safe_names(accounts, "sql", |account| &account.name);
		let accounts = warn_case_duplicates(accounts, "sql", |account| &account.name);
		let names: Vec<String> = accounts
			.iter()
			.map(|account| account.name.clone())
			.collect();
		*self.sql_accounts.write().expect("store lock") = accounts;
		self.track_sql_ids(&names);
		self.rebuild_directory();
	}

	/// Attach the live LDAP authenticator at construction and rebuild the
	/// directory so per-request LDAP binds are wired in (builder form).
	pub fn with_ldap_authenticator(mut self, ldap: Arc<LdapAuthenticator>) -> Self {
		self.ldap_auth = Some(ldap);
		self.rebuild_directory();
		self
	}

	/// Attach the shared metrics handle so every directory rebuilt from
	/// this point on bumps the audit counters (`auth_login_succeeded` /
	/// `auth_login_failed`) on every password-based authentication
	/// attempt. The structured tracing event is always emitted regardless
	/// — the counter is a derived view.
	pub fn with_metrics(mut self, metrics: Arc<crate::metrics::Metrics>) -> Self {
		self.metrics = Some(metrics);
		self.rebuild_directory();
		self
	}

	/// Attach the shared ban store consulted on every password
	/// authentication. `None` (the default) keeps the per-connection
	/// three-strikes counters as the only defence; with `[database]`
	/// configured the `serve` builder wires in a [`PgBanStore`].
	///
	/// [`PgBanStore`]: crate::antispam::bans::PgBanStore
	pub fn with_ban_store(mut self, store: Arc<dyn crate::antispam::bans::BanStore>) -> Self {
		self.ban_store = Some(store);
		self.rebuild_directory();
		self
	}

	/// The ban store attached to this store, when one is.
	pub fn ban_store(&self) -> Option<&Arc<dyn crate::antispam::bans::BanStore>> {
		self.ban_store.as_ref()
	}

	/// Replace the LDAP-sourced resolution accounts and rebuild the directory.
	/// Called by the background refresh task; static, dynamic and SQL accounts all
	/// keep precedence on conflict.
	pub fn set_ldap_accounts(&self, accounts: Vec<LdapAccount>) {
		let accounts = with_safe_names(accounts, "ldap", |account| &account.name);
		let accounts = warn_case_duplicates(accounts, "ldap", |account| &account.name);
		let names: Vec<String> = accounts
			.iter()
			.map(|account| account.name.clone())
			.collect();
		*self.ldap_accounts.write().expect("store lock") = accounts;
		self.track_ldap_ids(&names);
		self.rebuild_directory();
	}
}

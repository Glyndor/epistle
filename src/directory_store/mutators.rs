//! In-place mutators the `epistle account …` subcommands drive.
//!
//! Lives in a sibling so `mod.rs` stays under the per-file line
//! budget. The methods here all run through
//! [`AccountStore::mutate_store`] so the cross-process `flock` and
//! the "re-read before mutate" check the rest of the dynamic mutators
//! apply are inherited for free.

use crate::util::address::normalize;

use super::{AccountChanges, AccountStore, DynamicAccount, NewPassword, StoreError};

impl AccountStore {
	/// Add a dynamic account. `password_hash` must already be argon2id.
	pub fn add(&self, account: DynamicAccount) -> Result<(), StoreError> {
		self.add_if(account, || true)
	}

	/// [`add`](Self::add) for a caller whose authority was decided before the
	/// account was prepared: `authorize` is asked under the store's lock, and a
	/// refusal answers like an account that does not exist.
	pub fn add_if(
		&self,
		account: DynamicAccount,
		authorize: impl FnOnce() -> bool,
	) -> Result<(), StoreError> {
		self.add_if_with_name_conflict(account, authorize, |name, _| {
			StoreError::Duplicate(name.to_string())
		})
	}

	/// [`add_if`](Self::add_if) for a caller that answers a taken name by who
	/// holds it. `name_conflict` is given the name and the addresses of the
	/// account that has the name, as they are under the store's lock, and
	/// returns the error to refuse with.
	pub fn add_if_with_name_conflict(
		&self,
		mut account: DynamicAccount,
		authorize: impl FnOnce() -> bool,
		name_conflict: impl FnOnce(&str, &[String]) -> StoreError,
	) -> Result<(), StoreError> {
		account.name = super::normalize::account_name(&account.name);
		super::normalize::account(&mut account);
		account.display_name = super::display_name::stored(account.display_name.as_deref())?;
		self.mutate_store_hosted(|state| {
			if !authorize() {
				return Err(StoreError::NotFound(account.name.clone()));
			}
			super::validate_new_name(&account.name)?;
			self.check_name_and_addresses(&account)?;
			let holder = self
				.static_accounts
				.iter()
				.map(|existing| (existing.name.clone(), existing.addresses.clone()))
				.chain(
					state
						.accounts
						.iter()
						.map(|existing| (existing.name.clone(), existing.addresses.clone())),
				)
				.find(|(existing, _)| *existing == account.name)
				.or_else(|| {
					self.directory_account_views()
						.into_iter()
						.find(|(existing, _)| existing.eq_ignore_ascii_case(&account.name))
				});
			if let Some((known, addresses)) = holder {
				return Err(name_conflict(&known, &addresses));
			}
			super::trace::refuse_leftover(&self.path, &account.name)?;
			for raw in &account.addresses {
				if let Some(holder) = self.address_taken(&state.accounts, None, raw) {
					return Err(StoreError::Duplicate(holder));
				}
			}
			self.admit_addresses(&account.name, &account.addresses, account.addresses.len())?;
			// The tenant's cap on accounts is counted here, under the lock,
			// over the accounts the file holds now: the count and the
			// insert are one step, so two writers cannot both take the last
			// place.
			self.admit_tenant_accounts(
				&account.addresses,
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
			// Last, once nothing can refuse the account: the identifier, its
			// marker and its registry entry are written under this lock.
			self.issue_account_id(&mut account)?;
			account
				.password_changed_at
				.get_or_insert_with(crate::storage::delivery_log::now_epoch);
			state.accounts.push(account);
			Ok(())
		})?;
		Ok(())
	}

	/// Whether the named account comes from the static configuration. The
	/// CLI uses this to refuse "edit the config" hints without first
	/// attempting the mutation: the mutator returns `NotFound` either way,
	/// but the CLI wants the distinction so the error text can tell the
	/// operator where to make the change.
	pub fn is_static(&self, name: &str) -> bool {
		self.static_accounts
			.iter()
			.any(|account| account.name == name)
	}

	/// Set or clear a dynamic account's storage quota (bytes). `None`
	/// removes the per-account quota and falls back to the domain quota,
	/// then the server default, the same chain `quota_bytes = None` takes on
	/// a static account. Rebuilds the directory so the next IMAP
	/// `GETQUOTAROOT` and the next delivery quota check see the new
	/// value. Returns the previous value so the CLI can report the
	/// prior value and the new value without re-reading the file.
	/// `NotFound` for static and unknown accounts, `Invalid` for a quota larger
	/// than the account file can hold.
	pub fn set_quota_bytes(
		&self,
		name: &str,
		bytes: Option<u64>,
	) -> Result<Option<u64>, StoreError> {
		self.set_quota_bytes_if(name, bytes, || true)
	}

	/// [`set_quota_bytes`](Self::set_quota_bytes) for a caller whose authority
	/// was decided before the write waited for the store's lock: `authorize` is
	/// asked under that lock, and a refusal answers like an account that does
	/// not exist.
	pub fn set_quota_bytes_if(
		&self,
		name: &str,
		bytes: Option<u64>,
		authorize: impl FnOnce() -> bool,
	) -> Result<Option<u64>, StoreError> {
		let mut previous = None;
		if bytes.is_some_and(|bytes| bytes > crate::util::quota_size::MAX_QUOTA_BYTES) {
			return Err(StoreError::Invalid(
				"a quota cannot be larger than 8191P".to_string(),
			));
		}
		self.mutate_store(|state| {
			if !authorize() {
				return Err(StoreError::NotFound(name.to_string()));
			}
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			previous = Some(target.quota_bytes);
			target.quota_bytes = bytes;
			Ok(())
		})?;
		Ok(previous.expect("closure ran"))
	}

	/// Set or clear a dynamic account's protocol allowlist. `None` lifts
	/// the restriction and every protocol authenticates again, the
	/// pre-restriction behaviour. Rebuilds the directory so the gate in
	/// `Directory::authenticate_with_ip` reflects the new restriction on
	/// the next authentication attempt. `NotFound` for static and unknown
	/// accounts.
	pub fn set_allowed_protocols(
		&self,
		name: &str,
		protocols: Option<Vec<crate::config::Protocol>>,
	) -> Result<Option<Vec<crate::config::Protocol>>, StoreError> {
		self.set_allowed_protocols_if(name, protocols, |_| true)
	}

	/// [`set_allowed_protocols`](Self::set_allowed_protocols) for a caller
	/// that reads the account the write found: `authorize` is asked under the
	/// store's lock, and a refusal answers like an account that does not exist.
	pub fn set_allowed_protocols_if(
		&self,
		name: &str,
		protocols: Option<Vec<crate::config::Protocol>>,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<Option<Vec<crate::config::Protocol>>, StoreError> {
		let mut previous: Option<Option<Vec<crate::config::Protocol>>> = None;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.filter(|account| authorize(account))
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			previous = Some(target.allowed_protocols.clone());
			target.allowed_protocols = protocols;
			Ok(())
		})?;
		Ok(previous.expect("closure ran"))
	}

	/// Set or clear a dynamic account's `save_sent` preference.
	/// `Some(true)` enables the save (the default for accounts
	/// written before the field existed), `Some(false)` opts out.
	/// The mutator keeps the account field a tri-state so a future
	/// "inherit" value can land without breaking the on-disk
	/// format; today the helper accepts only the two boolean
	/// values. `NotFound` for static and unknown accounts.
	pub fn set_save_sent(&self, name: &str, value: bool) -> Result<Option<bool>, StoreError> {
		let mut previous: Option<Option<bool>> = None;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			previous = Some(target.save_sent);
			target.save_sent = Some(value);
			Ok(())
		})?;
		Ok(previous.expect("closure ran"))
	}

	/// Every address held by an account the SQL or LDAP backend loaded.
	pub(super) fn directory_addresses(&self) -> impl Iterator<Item = String> {
		let sql = self.sql_accounts.read().unwrap_or_else(|p| p.into_inner());
		let ldap = self.ldap_accounts.read().unwrap_or_else(|p| p.into_inner());
		let mut all: Vec<String> = Vec::new();
		all.extend(sql.iter().flat_map(|a| a.addresses.iter().cloned()));
		all.extend(ldap.iter().flat_map(|a| a.addresses.iter().cloned()));
		all.into_iter()
	}

	/// What already routes `raw`, when something does: a static account, a
	/// dynamic account other than `except`, an account from the SQL or LDAP
	/// directory, a static `[[alias]]`, or a masked address. The answer names
	/// the alias or the masked address that holds it, so the refusal says what
	/// holds the address; for an account it is `raw` itself. Callers are
	/// inside the locked mutate closure, so the check and the following
	/// write see the same accounts.
	pub(super) fn address_taken(
		&self,
		dynamic: &[DynamicAccount],
		except: Option<&str>,
		raw: &str,
	) -> Option<String> {
		let forms = claim_forms(raw);
		let wanted = normalize(raw);
		let same = |address: &String| forms.contains(&normalize(address));
		let used_by_account = self
			.static_accounts
			.iter()
			.flat_map(|existing| existing.addresses.iter())
			.chain(
				dynamic
					.iter()
					.filter(|existing| Some(existing.name.as_str()) != except)
					.flat_map(|existing| existing.addresses.iter()),
			)
			.any(same);
		let used_by_directory = self.directory_addresses().any(|address| same(&address));
		let used_by_alias = self
			.aliases
			.read()
			.expect("aliases lock")
			.iter()
			.any(|alias| same(&alias.address));
		let used_by_masked = self
			.masked
			.read()
			.unwrap_or_else(|poisoned| poisoned.into_inner())
			.get(&wanted)
			.is_some();
		if used_by_account || used_by_directory {
			Some(raw.to_string())
		} else if used_by_alias {
			Some(format!("alias address {raw}"))
		} else if used_by_masked {
			Some(format!("masked address {raw}"))
		} else {
			None
		}
	}

	// === Account lifecycle =================================================
	//
	// The mutators below are simple lookup-and-overwrite calls that the
	// CLI, the management API, and SCIM drive. They keep their previous
	// state where it matters (set_disabled, set_quota_bytes,
	// set_allowed_protocols above all do) so the caller can report the
	// prior value without re-reading the file.

	/// Remove a dynamic account. Static accounts cannot be removed here.
	pub fn remove(&self, name: &str) -> Result<(), StoreError> {
		self.mutate_store(|state| {
			// Refused before anything is written: the identifier is retired
			// below, and a refusal after that would leave it retired.
			if state.removals.contains_key(name) {
				return Err(StoreError::BeingRemoved(name.to_string()));
			}
			let held = state
				.accounts
				.iter()
				.find(|account| account.name == name)
				.and_then(|account| account.id);
			let before = state.accounts.len();
			state.accounts.retain(|account| account.name != name);
			if state.accounts.len() == before {
				return Err(StoreError::NotFound(name.to_string()));
			}
			self.retire_account_id(name, held)?;
			Ok(())
		})?;
		Ok(())
	}

	/// Replace the password hash (and SCRAM credentials) of a dynamic
	/// account. `hash` is already argon2id; `scram` is whatever the
	/// storage layer derived under the password policy at set-time.
	pub fn set_password_hash(
		&self,
		name: &str,
		hash: String,
		scram: Option<crate::smtp::scram::ScramStored>,
	) -> Result<(), StoreError> {
		self.set_password_hash_if(name, hash, scram, |_| true)
	}

	/// [`set_password_hash`](Self::set_password_hash) for a caller whose
	/// reach over the account was decided before the password was derived:
	/// `authorize` is asked about the account as it is under the store's
	/// lock, just before it is changed, and a refusal answers like an
	/// account that does not exist, with the credentials untouched. The
	/// account may have moved out of the caller's reach in between.
	pub fn set_password_hash_if(
		&self,
		name: &str,
		hash: String,
		scram: Option<crate::smtp::scram::ScramStored>,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<(), StoreError> {
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			if !authorize(target) {
				return Err(StoreError::NotFound(name.to_string()));
			}
			target.password_hash = hash;
			target.scram = scram;
			target.rehashed = None;
			super::credential_reset::password_replaced(target);
			Ok(())
		})?;
		Ok(())
	}

	/// Apply several changes to a dynamic account in one write, for a caller
	/// whose reach over the account was decided before the changes were
	/// prepared: `authorize` is asked about the account as it is under the
	/// store's lock. Either every change is written or none is: a value the
	/// store refuses, a refusal or an unknown account leaves it as it was.
	/// Returns the account as it was just before the write.
	pub fn change_account_if(
		&self,
		name: &str,
		changes: AccountChanges,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<DynamicAccount, StoreError> {
		let display_name = changes
			.display_name
			.as_deref()
			.map(|raw| super::display_name::validate_new(raw).map_err(StoreError::Invalid))
			.transpose()?;
		let mut previous = None;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			if !authorize(target) {
				return Err(StoreError::NotFound(name.to_string()));
			}
			previous = Some(target.clone());
			if let Some(disabled) = changes.disabled {
				super::credential_reset::set_disabled_flag(target, disabled);
			}
			if let Some(NewPassword { hash, scram }) = changes.password {
				target.password_hash = hash;
				target.scram = scram;
				target.rehashed = None;
				super::credential_reset::password_replaced(target);
			}
			if let Some(display_name) = display_name {
				target.display_name = display_name;
			}
			Ok(())
		})?;
		Ok(previous.expect("closure ran"))
	}

	/// Enable or disable a dynamic account (the SCIM `active` flag).
	/// Returns the previous state so callers can detect a no-op.
	pub fn set_disabled(&self, name: &str, disabled: bool) -> Result<bool, StoreError> {
		self.set_disabled_if(name, disabled, |_| true)
	}

	/// [`set_disabled`](Self::set_disabled) for a caller whose reach over the
	/// account was decided before the write: `authorize` is asked about the
	/// account as it is under the store's lock, just before it is changed, and
	/// a refusal answers like an account that does not exist. The returned
	/// previous state is the one read under that same lock.
	pub fn set_disabled_if(
		&self,
		name: &str,
		disabled: bool,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<bool, StoreError> {
		let mut previous = None;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			if !authorize(target) {
				return Err(StoreError::NotFound(name.to_string()));
			}
			previous = Some(target.disabled);
			super::credential_reset::set_disabled_flag(target, disabled);
			Ok(())
		})?;
		Ok(previous.expect("closure ran"))
	}

	/// Whether a dynamic account is administratively disabled.
	pub fn is_disabled(&self, name: &str) -> bool {
		self.dynamic
			.read()
			.expect("store lock")
			.iter()
			.find(|account| account.name == name)
			.is_some_and(|account| account.disabled)
	}

	/// Look up a dynamic account by name (case-sensitive). `None` for
	/// static accounts and unknown names.
	pub fn dynamic(&self, name: &str) -> Option<DynamicAccount> {
		self.dynamic
			.read()
			.expect("store lock")
			.iter()
			.find(|account| account.name == name)
			.cloned()
	}

	/// Snapshot every dynamic account (cloned). Used by SCIM's `List`
	/// and other read-only surfaces that need the full set without the
	/// lock.
	pub fn dynamic_accounts(&self) -> Vec<DynamicAccount> {
		self.dynamic.read().expect("store lock").clone()
	}
}

/// The held addresses that block a claim on `raw`, normalized: the address
/// itself and, when it carries a `+tag`, the address without it.
/// `alice+tag@host` delivers to `alice@host` unless it is held itself, so a
/// claim on the tagged form would divert the mail of whoever holds the base
/// address. Every check of a claim against an existing holder uses this, so
/// they cannot disagree about which claims collide.
pub(super) fn claim_forms(raw: &str) -> Vec<String> {
	let exact = normalize(raw);
	let mut forms = Vec::with_capacity(2);
	if let Some(base) = base_address(&exact) {
		forms.push(base);
	}
	forms.push(exact);
	forms
}

/// `local@domain` without a `+tag` in the local part, or `None` when the
/// address carries no tag. Delivery strips the same tag (see
/// `Directory::resolve`).
fn base_address(normalized: &str) -> Option<String> {
	let (local, domain) = normalized.rsplit_once('@')?;
	let cut = local.find('+').filter(|cut| *cut > 0)?;
	Some(format!("{}@{domain}", &local[..cut]))
}

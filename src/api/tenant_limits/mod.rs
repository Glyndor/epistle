//! Per-tenant runtime limits.
//!
//! The static `[[tenant]]` block defines the rules; this module holds the
//! runtime state that backs them. An empty `tenants` config is the identity:
//! every helper short-circuits to "no cap" and the server behaves exactly as
//! it did before tenancy was wired in.
//!
//! Three things are enforced:
//!
//! - **`max_accounts`**: an account whose addresses land in a tenant is
//!   counted against that tenant's account cap. Crossing the cap returns
//!   `409 Conflict` — waiting will not lift it, the cap lifts when an account
//!   is deleted or an operator raises it.
//! - **`quota_bytes`**: aggregate storage across every account in every
//!   domain of the tenant. Enforced on JMAP upload, alongside the per-account
//!   quota. The aggregate is computed from `account_usage_bytes` per account
//!   in the tenant's domains.
//! - **`submission_rate_limit_per_min`**: aggregate submission rate, on top
//!   of the existing per-account limiter. Both must pass.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use crate::api::jmap;
use crate::config::Tenant;
use crate::directory_store::AccountStore;
use crate::limits::TenantAccountCaps;
use crate::smtp::ratelimit::SendLimiter;
use crate::storage::MessageCrypto;
use crate::tenant_ids::{TenantId, TenantIds};

/// The runtime view of one tenant: the static limits plus a per-tenant
/// aggregate submission limiter shared across every SMTP listener and the
/// built-in OAuth submission path.
#[derive(Clone, Debug)]
pub struct TenantRuntime {
	/// The tenant's identifier. For a tenant without a name it is made from
	/// the tenant's position in the configuration and lasts one run: see
	/// [`crate::tenant_ids`].
	pub id: TenantId,
	/// The configured limit values (immutable after startup).
	pub config: Tenant,
	/// Aggregate submission limiter, present only when
	/// `submission_rate_limit_per_min` is configured.
	pub send_limiter: Option<Arc<SendLimiter>>,
	/// The tenant's domains, lowercased, for fast lookup.
	domains_lc: HashSet<String>,
	/// Bytes of uploads that passed the aggregate storage check and have not
	/// stored their blob yet. Shared by every clone of the runtime.
	reserved: Arc<Mutex<u64>>,
}

/// Bytes held against the aggregate storage cap of one or more tenants by an
/// upload that passed the check and has not stored its blob yet. They are
/// released when the guard is dropped, so a refusal or a failed write does
/// not leave the tenant charged.
#[derive(Debug, Default)]
pub struct AggregateReservation {
	held: Vec<(Arc<Mutex<u64>>, u64)>,
}

impl AggregateReservation {
	/// Add `size` bytes to `counter`; returns what the counter holds then.
	fn hold(&mut self, counter: &Arc<Mutex<u64>>, size: u64) -> u64 {
		let mut reserved = counter.lock().unwrap_or_else(|e| e.into_inner());
		*reserved = reserved.saturating_add(size);
		self.held.push((Arc::clone(counter), size));
		*reserved
	}
}

impl Drop for AggregateReservation {
	fn drop(&mut self) {
		for (counter, size) in self.held.drain(..) {
			let mut reserved = counter.lock().unwrap_or_else(|e| e.into_inner());
			*reserved = reserved.saturating_sub(size);
		}
	}
}

impl TenantRuntime {
	/// Build the runtime from the static config.
	fn from_config(id: TenantId, config: Tenant) -> Self {
		let domains_lc = config
			.domains
			.iter()
			.map(|domain| domain.to_ascii_lowercase())
			.collect();
		// `SendLimiter` takes the ceiling per check rather than at
		// construction since the per-domain limits landed, so the tenant's
		// number travels to `check` instead of into `new`.
		let send_limiter = config
			.submission_rate_limit_per_min
			.map(|_| Arc::new(SendLimiter::for_authenticated_keys(60)));
		TenantRuntime {
			id,
			config,
			send_limiter,
			domains_lc,
			reserved: Arc::new(Mutex::new(0)),
		}
	}

	/// Whether `domain` (any case) is one of this tenant's domains.
	fn owns_domain(&self, domain: &str) -> bool {
		self.domains_lc.contains(&domain.to_ascii_lowercase())
	}

	/// The tenant's display name (configured `name`, or `<unnamed>`).
	fn label(&self) -> String {
		self.config
			.name
			.clone()
			.unwrap_or_else(|| "<unnamed tenant>".to_string())
	}
}

/// The aggregate tenant state shared with every API handler and the SMTP
/// submission path. With no configured tenants it is a no-op: every check
/// returns `Ok` because the search map is empty.
#[derive(Default, Clone, Debug)]
pub struct TenantLimits {
	/// One entry per `[[tenant]]`, by the tenant's identifier. Nothing is
	/// indexed by the position of the block in the configuration, so
	/// reordering the blocks does not change which tenant a counter belongs
	/// to.
	tenants: BTreeMap<TenantId, TenantRuntime>,
	/// Reverse index: domain (lowercased) → the tenant that owns it.
	by_domain: HashMap<String, TenantId>,
	/// The cap each tenant puts on the accounts it holds. The same rule the
	/// account store applies inside the write that adds one, so the early
	/// check and the locked write refuse alike.
	accounts: TenantAccountCaps,
}

/// No configured tenant holds this identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownTenant(pub TenantId);

impl fmt::Display for UnknownTenant {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "no configured tenant holds the identifier {}", self.0)
	}
}

impl std::error::Error for UnknownTenant {}

impl TenantLimits {
	/// Build the runtime from the static config, with identifiers that no
	/// registry stores (see [`TenantIds::derived`]): for tests and for
	/// callers that run without a data directory. The server builds it with
	/// [`TenantLimits::from_config_with_ids`].
	pub fn from_config(tenants: &[Tenant]) -> Self {
		Self::from_config_with_ids(tenants, &TenantIds::derived(tenants))
	}

	/// Build the runtime from the static config, each tenant under the
	/// identifier `ids` holds for its position. An empty `tenants` slice
	/// produces the identity `TenantLimits`, which short-circuits every check
	/// to "no cap" — the pre-tenancy behaviour is preserved bit for bit.
	pub fn from_config_with_ids(tenants: &[Tenant], ids: &TenantIds) -> Self {
		if tenants.is_empty() {
			return TenantLimits::default();
		}
		let mut runtimes: BTreeMap<TenantId, TenantRuntime> = BTreeMap::new();
		let mut by_domain: HashMap<String, TenantId> = HashMap::new();
		for (position, tenant) in tenants.iter().enumerate() {
			let runtime = TenantRuntime::from_config(ids.at(position), tenant.clone());
			for domain in &runtime.domains_lc {
				by_domain.insert(domain.clone(), runtime.id);
			}
			runtimes.insert(runtime.id, runtime);
		}
		TenantLimits {
			tenants: runtimes,
			by_domain,
			accounts: TenantAccountCaps::from_tenants(tenants),
		}
	}

	/// Whether any tenant limits are configured. Cheap; lets call sites skip
	/// work without holding the aggregate locks.
	pub fn is_empty(&self) -> bool {
		self.tenants.is_empty()
	}

	/// All configured tenants, by identifier.
	pub fn tenants(&self) -> &BTreeMap<TenantId, TenantRuntime> {
		&self.tenants
	}

	/// The identifier of the configured tenant that owns `domain` (any case),
	/// or `None` when no configured tenant owns it. The identifier names the
	/// tenant itself, not the domain: every domain of one tenant answers the
	/// same, so a caller can tell one tenant from another whatever domains it
	/// looks at.
	pub fn tenant_id_of_domain(&self, domain: &str) -> Option<TenantId> {
		self.by_domain.get(&domain.to_ascii_lowercase()).copied()
	}

	/// Every tenant that owns at least one of `addresses`, in the order the
	/// addresses reach them. Used by quota and rate-limit paths: an account
	/// straddling two tenants counts against both, matching the existing
	/// all-vs-any rule for reach (`src/api/authorization/mod.rs`).
	fn tenants_for_addresses<'a, I>(&'a self, addresses: I) -> Vec<&'a TenantRuntime>
	where
		I: IntoIterator<Item = &'a str>,
	{
		let mut seen: HashSet<TenantId> = HashSet::new();
		let mut result = Vec::new();
		for raw in addresses {
			let Some((_, domain)) = raw.rsplit_once('@') else {
				continue;
			};
			if let Some(id) = self.by_domain.get(&domain.to_ascii_lowercase())
				&& seen.insert(*id)
				&& let Some(tenant) = self.tenants.get(id)
			{
				result.push(tenant);
			}
		}
		result
	}

	/// Count accounts whose addresses touch the tenant's domains. A static or
	/// dynamic account counts as one regardless of how many of its addresses
	/// land in the tenant.
	///
	/// A tenant that is not configured is an error, never a count of zero.
	pub fn tenant_account_count(
		&self,
		tenant: TenantId,
		store: &AccountStore,
	) -> Result<u64, UnknownTenant> {
		let tenant = self.tenants.get(&tenant).ok_or(UnknownTenant(tenant))?;
		let views = store.account_views();
		Ok(views
			.into_iter()
			.filter(|(_, addresses, _)| {
				addresses.iter().any(|raw| {
					raw.rsplit_once('@')
						.is_some_and(|(_, domain)| tenant.owns_domain(domain))
				})
			})
			.count() as u64)
	}

	/// Reject the creation of a new account whose addresses touch a tenant
	/// that has already reached its `max_accounts` cap. Returns the tenant
	/// label of the first tenant at its cap; `Ok(())` when every tenant the
	/// account touches is still under its cap (or no tenant owns the
	/// account's domains).
	///
	/// This is the early check: it counts the accounts the store holds now.
	/// The write that follows counts again under its own lock, so the two
	/// report the same refusal.
	pub fn check_account_creation(
		&self,
		store: &AccountStore,
		addresses: &[String],
	) -> Result<(), String> {
		let accounts = account_addresses(store);
		match self
			.accounts
			.refuse_creation(addresses, accounts.iter().map(|held| held.as_slice()))
		{
			Some(message) => Err(message),
			None => Ok(()),
		}
	}

	/// Like [`Self::check_account_creation`], for an existing account whose
	/// addresses change from `current` to `proposed`. Only a tenant the account
	/// does not already count against is checked: it takes a place there, while
	/// a tenant it already belongs to loses or keeps the one it had.
	pub fn check_account_move(
		&self,
		store: &AccountStore,
		current: &[String],
		proposed: &[String],
	) -> Result<(), String> {
		let accounts = account_addresses(store);
		match self.accounts.refuse_move(
			current,
			proposed,
			accounts.iter().map(|held| held.as_slice()),
		) {
			Some(message) => Err(message),
			None => Ok(()),
		}
	}

	/// The names of the accounts whose usage counts against a storage cap
	/// that also covers `account_addresses`. Empty when no such cap applies.
	pub(crate) fn storage_members(
		&self,
		store: &AccountStore,
		account_addresses: &[String],
	) -> Vec<String> {
		let mut capped = self.tenants_for_addresses(account_addresses.iter().map(String::as_str));
		capped.retain(|tenant| tenant.config.quota_bytes.is_some());
		if capped.is_empty() {
			return Vec::new();
		}
		store
			.account_views()
			.into_iter()
			.filter(|(_, addresses, _)| {
				addresses.iter().any(|raw| {
					raw.rsplit_once('@').is_some_and(|(_, domain)| {
						capped.iter().any(|tenant| tenant.owns_domain(domain))
					})
				})
			})
			.map(|(name, _, _)| name)
			.collect()
	}

	/// The aggregate storage used (bytes) by every account whose addresses
	/// touch `tenant`. Each account is counted once even if multiple of its
	/// addresses are in the tenant. A tenant that is not configured is an
	/// error, never a usage of zero.
	pub fn tenant_usage_bytes(
		&self,
		tenant: TenantId,
		store: &AccountStore,
		data_dir: &std::path::Path,
		crypto: &MessageCrypto,
	) -> Result<u64, UnknownTenant> {
		let tenant = self.tenants.get(&tenant).ok_or(UnknownTenant(tenant))?;
		Ok(usage_bytes(tenant, store, data_dir, crypto))
	}

	/// Reject an upload that would push the tenant (if any) owning
	/// `account_addresses` over its `quota_bytes`. `additional` is the size
	/// in bytes of the upload about to be stored.
	///
	/// Returns `Ok(())` when no tenant owns any of the addresses, or every
	/// tenant is still under its cap after the upload. Nothing stays
	/// reserved: an upload that stores its blob afterwards uses
	/// [`TenantLimits::reserve_aggregate_quota`].
	pub fn check_aggregate_quota(
		&self,
		store: &AccountStore,
		data_dir: &std::path::Path,
		crypto: &MessageCrypto,
		account_addresses: &[String],
		additional: u64,
	) -> Result<(), String> {
		self.reserve_aggregate_quota(store, data_dir, crypto, account_addresses, additional)
			.map(drop)
	}

	/// [`TenantLimits::check_aggregate_quota`] that keeps `additional` bytes
	/// reserved against every tenant it checked until the returned guard is
	/// dropped. The reservation is added before the usage is read, so every
	/// upload that checks afterwards counts it: of uploads at the same
	/// moment, those that fit under the cap together are admitted and no
	/// more. A reservation that finished in between is at worst counted
	/// twice, which refuses a little more and never less.
	pub fn reserve_aggregate_quota(
		&self,
		store: &AccountStore,
		data_dir: &std::path::Path,
		crypto: &MessageCrypto,
		account_addresses: &[String],
		additional: u64,
	) -> Result<AggregateReservation, String> {
		let mut guard = AggregateReservation::default();
		for tenant in self.tenants_for_addresses(account_addresses.iter().map(String::as_str)) {
			let Some(cap) = tenant.config.quota_bytes else {
				continue;
			};
			let reserved = guard.hold(&tenant.reserved, additional);
			let usage = usage_bytes(tenant, store, data_dir, crypto);
			if usage.saturating_add(reserved) > cap {
				return Err(format!(
					"tenant \"{}\" has reached its aggregate storage cap of {cap} bytes",
					tenant.label()
				));
			}
		}
		Ok(guard)
	}

	/// Every per-tenant aggregate submission limiter, by identifier. Empty
	/// when no tenant configures a rate limit; the SMTP and OAuth paths
	/// check each one in turn.
	pub fn aggregate_send_limiters(&self) -> impl Iterator<Item = &Arc<SendLimiter>> {
		self.tenants
			.values()
			.filter_map(|tenant| tenant.send_limiter.as_ref())
	}

	/// Whether any tenant configures a submission rate limit.
	pub fn has_rate_limits(&self) -> bool {
		self.aggregate_send_limiters().next().is_some()
	}

	/// `(limiter, key, per-minute cap)` of every tenant that owns one of
	/// `account_addresses` and configures a submission rate limit. The key
	/// is the tenant's identifier; each tenant has its own limiter, so two
	/// tenants never share a count. Feeds
	/// [`Budget`](crate::smtp::submission_budget::Budget), which charges
	/// them together with the per-account limit.
	pub fn submission_limiters(
		&self,
		account_addresses: &[String],
	) -> Vec<(Arc<SendLimiter>, String, u32)> {
		self.tenants_for_addresses(account_addresses.iter().map(String::as_str))
			.into_iter()
			.filter_map(|tenant| {
				let limiter = tenant.send_limiter.as_ref()?;
				let per_min = tenant.config.submission_rate_limit_per_min?;
				Some((Arc::clone(limiter), tenant.id.to_string(), per_min))
			})
			.collect()
	}

	/// Charge one submission with `recipient_count` recipients against
	/// every tenant that owns one of `account_addresses`: all of them or
	/// none. `Ok(())` when every tenant is under its cap or none owns any
	/// address.
	pub fn check_aggregate_rate(
		&self,
		account_addresses: &[String],
		recipient_count: u32,
		now: u64,
	) -> Result<(), crate::smtp::submission_budget::OverLimit> {
		let budget =
			crate::smtp::submission_budget::Budget::for_account("", None, Some(self), || {
				account_addresses.to_vec()
			});
		budget.charge(recipient_count, now).map(drop)
	}
}

/// The addresses every account the store holds now owns, static and dynamic
/// alike: what the tenant's account cap counts.
fn account_addresses(store: &AccountStore) -> Vec<Vec<String>> {
	store
		.account_views()
		.into_iter()
		.map(|(_, addresses, _)| addresses)
		.collect()
}

/// The aggregate storage used (bytes) by every account whose addresses touch
/// `tenant`, each counted once.
fn usage_bytes(
	tenant: &TenantRuntime,
	store: &AccountStore,
	data_dir: &std::path::Path,
	crypto: &MessageCrypto,
) -> u64 {
	let mut total: u64 = 0;
	let mut counted: HashSet<String> = HashSet::new();
	for (name, addresses, _) in store.account_views() {
		if !addresses.iter().any(|raw| {
			raw.rsplit_once('@')
				.is_some_and(|(_, domain)| tenant.owns_domain(domain))
		}) {
			continue;
		}
		if !counted.insert(name.clone()) {
			continue;
		}
		let partition = crate::storage::BlobAccount::new_with_id(&name, store.account_id(&name));
		total = total.saturating_add(match partition {
			Some(partition) => jmap::account_usage_of(data_dir, &partition, crypto),
			None => jmap::account_usage_bytes(data_dir, &name, crypto),
		});
	}
	total
}

#[cfg(test)]
mod tests;

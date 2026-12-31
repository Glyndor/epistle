//! Tenant config validation, split out of `src/config/validate/mod.rs` to keep both files
//! under the per-file line limit.

use std::collections::{HashMap, HashSet};

use super::{Config, ConfigError};
use crate::config::validate_dns_name;
use crate::config::{Limit, Tenant};

impl Config {
	pub(super) fn validate_tenants(&self) -> Result<(), ConfigError> {
		if let Some(storage) = &self.storage {
			storage.folders.validate(self)?;
			if let Some(cleanup) = &storage.cleanup {
				cleanup.validate(self)?;
			}
		}
		if let Some(storage) = &self.storage
			&& storage.tenant_keys
			&& !storage.encrypt_at_rest
		{
			return Err(ConfigError::Invalid(
				"[storage] tenant_keys = true needs encrypt_at_rest = true".into(),
			));
		}
		if let Some(storage) = &self.storage
			&& storage.tenant_keys
			&& matches!(
				storage.blobs.as_ref(),
				Some(crate::config::BlobBackendConfig::S3(_))
			) {
			return Err(ConfigError::Invalid(
				"[storage] tenant_keys = true is not supported with S3 blobs; use filesystem blobs until a backend-aware migration exists".into(),
			));
		}
		if self.tenants.is_empty() {
			return Ok(());
		}
		let configured_domains: HashSet<String> = self
			.domains
			.iter()
			.map(|domain| domain.to_ascii_lowercase())
			.collect();
		// Keyed by the stored form of the name, the one the suppression
		// directories are named after, so two names that would share one
		// list are refused here.
		let mut names_seen: HashMap<String, String> = HashMap::new();
		// The first tenant to claim a domain wins; every subsequent claim is
		// rejected, naming both tenants in the message so the operator can
		// disambiguate without flipping back through the file.
		let mut domain_owner: HashMap<String, String> = HashMap::new();
		for tenant in &self.tenants {
			if let Some(name) = &tenant.name
				&& let Some(first) =
					names_seen.insert(crate::util::address::normalize(name), name.clone())
			{
				return Err(ConfigError::Invalid(if first == *name {
					format!("[[tenant]] name \"{name}\" is declared more than once")
				} else {
					format!(
						"[[tenant]] names \"{first}\" and \"{name}\" differ only in case or spacing; they would share one suppression list"
					)
				}));
			}
			if tenant.encryption_key_file.is_some() && tenant.name.is_none() {
				return Err(ConfigError::Invalid(
					"a [[tenant]] with encryption_key_file needs a name, which the key is known by"
						.into(),
				));
			}
			if let Some(max) = tenant.max_domains
				&& (max as usize) < tenant.domains.len()
			{
				return Err(ConfigError::Invalid(format!(
					"[[tenant]] {} max_domains ({max}) is smaller than the number of domains declared ({})",
					tenant_label(tenant),
					tenant.domains.len()
				)));
			}
			let mut seen_in_tenant: HashSet<String> = HashSet::new();
			for raw in &tenant.domains {
				validate_dns_name("tenant domain", raw)?;
				let lc = raw.to_ascii_lowercase();
				if !configured_domains.contains(&lc) {
					return Err(ConfigError::Invalid(format!(
						"[[tenant]] {} domain \"{raw}\" is not a configured domain",
						tenant_label(tenant)
					)));
				}
				if !seen_in_tenant.insert(lc.clone())
					&& let Some(name) = &tenant.name
				{
					return Err(ConfigError::Invalid(format!(
						"[[tenant]] \"{name}\" declares domain \"{raw}\" more than once"
					)));
				}
				if let Some(other) = domain_owner.get(&lc) {
					return Err(ConfigError::Invalid(format!(
						"domain \"{raw}\" is claimed by both tenants \"{other}\" and \"{}\"",
						tenant_label(tenant)
					)));
				}
				domain_owner.insert(lc, tenant_label(tenant).to_string());
			}
			if let Some(tenant_quota) = tenant.quota_bytes {
				let mut sum: u64 = 0;
				for domain in &tenant.domains {
					if let Some(bytes) = self.domain_quotas.get(domain) {
						sum = sum.saturating_add(*bytes);
					}
				}
				if sum > tenant_quota {
					return Err(ConfigError::Invalid(format!(
						"[[tenant]] {} quota_bytes ({tenant_quota}) is below the sum of its domains' domain_quotas ({sum})",
						tenant_label(tenant)
					)));
				}
			}
		}
		Ok(())
	}
}

impl Config {
	/// A tenant's `[tenant.webhook]` passes the checks the server-wide one
	/// does, names the tenant's domains for it to receive anything, and signs
	/// with a secret no other webhook uses: an event of one tenant must never
	/// verify as another's, and the server-wide receiver is not a tenant's.
	pub(super) fn validate_tenant_webhooks(&self) -> Result<(), ConfigError> {
		// Each secret with the position of the tenant that signs with it (none
		// for the server-wide one) and its name for the message.
		let mut holders: HashMap<&str, (Option<usize>, String)> = HashMap::new();
		if let Some(secret) = self.webhook.as_ref().and_then(|w| w.secret.as_deref()) {
			holders.insert(secret, (None, "the server-wide [webhook]".to_string()));
		}
		for (position, tenant) in self.tenants.iter().enumerate() {
			let Some(webhooks) = &tenant.webhook else {
				continue;
			};
			let label = tenant_label(tenant);
			if let Some(max) = self.max_webhooks_of(tenant)
				&& webhooks.0.len() as u64 > max
			{
				return Err(ConfigError::Invalid(format!(
					"tenant \"{label}\" declares {} webhooks and max_webhooks allows {max}",
					webhooks.0.len()
				)));
			}
			for webhook in &webhooks.0 {
				webhook.validate_as(&format!("[tenant.webhook] of tenant \"{label}\""))?;
				if tenant.domains.is_empty() {
					return Err(ConfigError::Invalid(format!(
						"[tenant.webhook] of tenant \"{label}\" receives nothing: the tenant lists no domains"
					)));
				}
				let Some(secret) = webhook.secret.as_deref() else {
					continue;
				};
				let owner = format!("tenant \"{label}\"");
				match holders.get(secret) {
					Some((holder, other)) if *holder != Some(position) => {
						return Err(ConfigError::Invalid(format!(
							"[tenant.webhook] of {owner} signs with the same secret as {other}; \
							 a tenant's events must be signed with a secret of its own"
						)));
					}
					Some(_) => {}
					None => {
						holders.insert(secret, (Some(position), owner));
					}
				}
			}
		}
		Ok(())
	}

	/// The most webhooks `tenant` may declare: what its `[[limit_scope]]`
	/// says, else `[limits]`, else 5. `None` for `"unlimited"`.
	fn max_webhooks_of(&self, tenant: &Tenant) -> Option<u64> {
		let scoped = tenant.name.as_deref().and_then(|name| {
			self.limit_scopes
				.iter()
				.find(|scope| scope.tenant.as_deref() == Some(name))
				.and_then(|scope| scope.caps.max_webhooks)
		});
		match scoped.or(self.limits.max_webhooks) {
			Some(Limit::Max(max)) => Some(max),
			Some(Limit::Unlimited) => None,
			None => Some(crate::limits::DEFAULT_WEBHOOKS),
		}
	}
}

/// A short label for a tenant in error messages: the configured `name` if any,
/// else `"<unnamed tenant>"`. Two unnamed tenants sharing a domain would still
/// fail validation, but the message stays readable.
fn tenant_label(tenant: &Tenant) -> String {
	tenant
		.name
		.clone()
		.unwrap_or_else(|| "<unnamed tenant>".to_string())
}

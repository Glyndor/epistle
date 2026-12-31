//! Per-tenant limits: aggregate caps the operator sets on a group of domains
//! to make tenancy fit for resellers.
//!
//! A tenant is a named bag of domains with optional limits on accounts,
//! domains, aggregate storage and submission rate. With no `[[tenant]]` block
//! the server runs exactly as it always has — the empty list is the identity
//! the rest of the code branches against.
//!
//! A tenant limit is enforced on top of (never instead of) the per-domain and
//! per-account limits the rest of the config carries. When `quota_bytes` is
//! set, the sum of every configured `domain_quotas` entry that lands inside
//! the tenant must fit under it; anything else is a config error because the
//! cap would be unreachable.

use serde::Deserialize;

/// One tenant: a named collection of domains with optional aggregate limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
	/// Stable identifier for the tenant. Operators see it in error messages;
	/// it never appears in a network response.
	#[serde(default)]
	pub name: Option<String>,
	/// Domains that belong to this tenant. Every entry must also appear under
	/// the top-level `domains` list — a tenant cannot own a domain the
	/// server does not host.
	#[serde(default)]
	pub domains: Vec<String>,
	/// Aggregate storage cap (bytes) across every account in every domain of
	/// this tenant. Absent means no aggregate cap; the per-domain and
	/// per-account quotas still apply.
	#[serde(default)]
	pub quota_bytes: Option<u64>,
	/// Maximum number of accounts (static + dynamic) this tenant may hold.
	/// Absent means no cap.
	#[serde(default)]
	pub max_accounts: Option<u64>,
	/// Maximum number of domains this tenant may declare. Absent means no
	/// cap; the cap cannot be lower than `domains.len()` because that would
	/// make the tenant unloadable.
	#[serde(default)]
	pub max_domains: Option<u64>,
	/// Aggregate submission rate ceiling for the tenant (messages per minute,
	/// summed across every authenticated sender in every domain of the
	/// tenant). Sits on top of — not in place of — the global
	/// `submission_rate_limit_per_min` per-account limiter.
	#[serde(default)]
	pub submission_rate_limit_per_min: Option<u32>,
	/// Path to a `0600` file holding this tenant's own base64 32-byte
	/// at-rest encryption key (`epistle storage-keygen`), ideally off the
	/// data disk. Requires `name`, which the key is known by, and a
	/// `[storage]` key. Read at start: a missing or unreadable file stops
	/// the server. It is a reference to the key, never the key itself.
	#[serde(default)]
	pub encryption_key_file: Option<std::path::PathBuf>,
	/// Where this tenant's events go, instead of the server-wide
	/// `[webhook]`, one `[tenant.webhook]` or several `[[tenant.webhook]]`
	/// up to `max_webhooks`: a tenant's receiver sees the events of the tenant's
	/// domains and nobody else's, and signs with its own secret. Absent
	/// keeps the tenant's events on the server-wide webhook.
	#[serde(default)]
	pub webhook: Option<crate::config::TenantWebhooks>,
}

#[cfg(test)]
mod tests;

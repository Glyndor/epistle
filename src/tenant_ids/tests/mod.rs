//! Tests for the tenant identifier and its registry.

mod id_type;
mod lifecycle;
mod rename;

use crate::config::Tenant;

/// A tenant with only a name (or none).
fn tenant(name: Option<&str>) -> Tenant {
	Tenant {
		name: name.map(str::to_string),
		domains: Vec::new(),
		quota_bytes: None,
		max_accounts: None,
		max_domains: None,
		submission_rate_limit_per_min: None,
		encryption_key_file: None,
		webhook: None,
	}
}

/// Tenants with these names, in this order.
fn named(names: &[&str]) -> Vec<Tenant> {
	names.iter().map(|name| tenant(Some(name))).collect()
}

//! Tenants are told apart by identifier, not by their place in the
//! configuration.

use super::base::store_with;
use super::*;
use crate::config::Tenant;
use crate::tenant_ids::{TenantId, TenantIds};

fn tenant(name: Option<&str>, domain: &str, quota_bytes: Option<u64>) -> Tenant {
	Tenant {
		name: name.map(str::to_string),
		domains: vec![domain.to_string()],
		quota_bytes,
		max_accounts: None,
		max_domains: None,
		submission_rate_limit_per_min: None,
		encryption_key_file: None,
		webhook: None,
	}
}

/// The limits `serve` builds for `tenants`, after assigning identifiers in
/// `dir`.
fn limits_in(dir: &std::path::Path, tenants: &[Tenant]) -> TenantLimits {
	let (ids, _) = TenantIds::assign(dir, tenants).expect("assign");
	TenantLimits::from_config_with_ids(tenants, &ids)
}

fn reserve(
	limits: &TenantLimits,
	store: &AccountStore,
	dir: &std::path::Path,
	address: &str,
	size: u64,
) -> Result<AggregateReservation, String> {
	limits.reserve_aggregate_quota(
		store,
		dir,
		&crate::storage::MessageCrypto::disabled(),
		&[address.to_string()],
		size,
	)
}

#[test]
fn reordering_the_blocks_does_not_change_which_tenant_a_quota_is_charged_to() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(&["a.example", "b.example"], &[("ann", &["ann@a.example"])]);
	let a = tenant(Some("a"), "a.example", Some(100));
	let b = tenant(Some("b"), "b.example", Some(50));
	let mut owners = Vec::new();
	for order in [[a.clone(), b.clone()], [b, a]] {
		let limits = limits_in(dir.path(), &order);
		let first = reserve(&limits, &store, dir.path(), "x@a.example", 80);
		assert!(first.is_ok(), "80 bytes fit under the 100 of tenant a");
		let second = reserve(&limits, &store, dir.path(), "x@a.example", 80);
		let message = second.expect_err("tenant a is full");
		assert!(message.contains("\"a\""), "{message}");
		assert!(
			reserve(&limits, &store, dir.path(), "x@b.example", 40).is_ok(),
			"what tenant a holds is not charged to tenant b"
		);
		owners.push(limits.tenant_id_of_domain("a.example").expect("owner"));
	}
	assert_eq!(
		owners[0], owners[1],
		"the same tenant owns the domain at both starts"
	);
}

#[test]
fn a_tenant_without_a_name_still_has_its_limits() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(&["u.example"], &[]);
	let limits = limits_in(dir.path(), &[tenant(None, "u.example", Some(10))]);
	let message =
		reserve(&limits, &store, dir.path(), "x@u.example", 20).expect_err("over its cap");
	assert!(message.contains("<unnamed tenant>"), "{message}");
	assert!(
		!dir.path().join("tenant-ids.toml").exists(),
		"an identifier made from a position is never stored"
	);
}

#[test]
fn asking_for_a_tenant_that_is_not_configured_is_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(&["a.example"], &[("ann", &["ann@a.example"])]);
	let limits = limits_in(dir.path(), &[tenant(Some("a"), "a.example", None)]);
	let id = limits.tenant_id_of_domain("A.EXAMPLE").expect("owner");
	assert_eq!(limits.tenant_account_count(id, &store), Ok(1));
	let unknown = TenantId::new();
	assert_eq!(
		limits.tenant_account_count(unknown, &store),
		Err(UnknownTenant(unknown))
	);
	assert_eq!(
		limits.tenant_usage_bytes(
			unknown,
			&store,
			dir.path(),
			&crate::storage::MessageCrypto::disabled()
		),
		Err(UnknownTenant(unknown))
	);
	assert!(limits.tenants().contains_key(&id));
}

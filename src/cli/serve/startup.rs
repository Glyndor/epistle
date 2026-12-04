//! Small startup operations shared by the listener orchestration.

use crate::config::Config;
use std::sync::Arc;

pub(super) fn api_keys(config: &Config) -> Arc<crate::api::ApiKeySet> {
	// A file an earlier build wrote may hold keys that a rollback would widen;
	// this writes them the way 0.15.0 does, and writes nothing when they are.
	if let Err(error) = crate::api::ApiKeyStore::open(&config.data_dir)
		.and_then(|mut store| store.prepare_for_v014())
	{
		tracing::warn!(%error, "api_keys.toml not prepared for a rollback");
	}
	Arc::new(
		crate::api::ApiKeySet::open(&config.data_dir)
			.unwrap_or_else(|error| {
				tracing::warn!(%error, "api_keys.toml unreadable at startup; no API keys loaded until it is fixed");
				crate::api::ApiKeySet::empty()
			}),
	)
}

/// Give every named `[[tenant]]` its identifier (see [`crate::tenant_ids`]).
/// The start stops when the registry cannot be read or written: the lists kept
/// by identifier would otherwise be taken for another tenant's, or retired.
pub(super) fn assign_tenant_ids(config: &Config) -> std::io::Result<crate::tenant_ids::TenantIds> {
	let (ids, done) = crate::tenant_ids::TenantIds::assign(&config.data_dir, &config.tenants)
		.map_err(|error| {
			std::io::Error::new(
				error.kind(),
				format!("cannot assign the tenant identifiers: {error}"),
			)
		})?;
	if done.changed() {
		tracing::info!(
			created = done.created,
			retired = done.retired,
			"tenant identifiers updated"
		);
	}
	Ok(ids)
}

pub(super) fn ipv4_any_ports(config: &Config) -> std::collections::HashSet<u16> {
	config
		.listeners
		.iter()
		.filter(|l| matches!(l.addr, std::net::IpAddr::V4(v4) if v4.is_unspecified()))
		.map(|l| l.socket_addr().port())
		.collect()
}

pub(super) fn subjectpass(
	config: &Config,
	has_database: bool,
) -> std::io::Result<Option<crate::antispam::subjectpass::SubjectPass>> {
	if !config.subjectpass.enabled || !has_database {
		return Ok(None);
	}
	crate::antispam::subjectpass::SubjectPass::open(&config.data_dir)
		.map(Some)
		.inspect_err(|error| eprintln!("error: cannot open subjectpass key: {error}"))
}

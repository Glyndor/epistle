//! Small startup operations shared by the listener orchestration.

use crate::config::Config;
use std::sync::Arc;

/// Open the logs of the data directory: the log identifiers and the audit log.
pub(super) fn open_logs(config: &Config) -> std::io::Result<()> {
	crate::log_id::init(&config.data_dir)?;
	crate::storage::audit_log::install(&config.data_dir, config.audit.keep_days);
	Ok(())
}

/// What the data directory needs before anything reads it: the key the decoy
/// salts come from, and the removal of the staging files a crash left. The
/// returned thread removes the other temporary files; the start does not wait
/// for it.
pub(super) fn prepare_data_dir(
	data_dir: &std::path::Path,
	now: std::time::SystemTime,
) -> std::thread::JoinHandle<()> {
	// A data directory that refuses the key file still starts the server: the
	// process keeps its own decoy key, so the salts shown for logins nobody
	// holds change at each start, as they did before the file existed.
	if let Err(error) = crate::smtp::scram::decoy::init(data_dir) {
		tracing::warn!(
			%error,
			"scram-decoy.key cannot be opened; decoy salts change at each start"
		);
	}
	// Staging files that have sat for long enough are left by a crash and will
	// never be renamed into place; a newer one may be a write in progress by
	// a process that shares the store, and is kept.
	match crate::storage::sweep_staging(data_dir) {
		Ok(0) => {}
		Ok(removed) => tracing::info!(removed, "staging files left by a crash were removed"),
		Err(error) => tracing::warn!(%error, "staging files could not be swept"),
	}
	// The other temporary files are looked for in every folder the server
	// writes, which on a large store takes longer than a start should, and
	// nothing the server does next depends on the result.
	let data_dir = data_dir.to_path_buf();
	std::thread::spawn(
		move || match crate::storage::sweep_temporaries_at(&data_dir, now) {
			0 => {}
			removed => tracing::info!(
				removed,
				"temporary files left by a killed write were removed"
			),
		},
	)
}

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
	let band = config.subjectpass;
	crate::antispam::subjectpass::SubjectPass::open(&config.data_dir)
		.map(|pass| Some(pass.with_band(band.uncertain_low, band.uncertain_high)))
		.inspect_err(|error| eprintln!("error: cannot open subjectpass key: {error}"))
}

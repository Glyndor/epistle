//! The tasks that run beside the listeners. `serve` starts them once the
//! privileges are dropped: they write under the data directory, and a file
//! root makes there is one the service user cannot open.

use std::sync::Arc;

use super::{ServeRole, evidence, tasks, undo};
use crate::config::Config;
use crate::shutdown::Drain;
use crate::storage::MessageCrypto;
use crate::storage::undo::Releaser;

/// Start the alarm emails, once the privileges are dropped. Nothing starts
/// unless some scope turns `calendar_email_alarms` on.
pub(super) fn start_alarms(
	config: &Config,
	account_store: &Arc<crate::directory_store::AccountStore>,
	sink: &Arc<dyn crate::smtp::sink::MessageSink>,
	drain: &Arc<crate::shutdown::Drain>,
) {
	if !crate::webdav::alarms::any_enabled(config) {
		return;
	}
	let (on, owner) = (account_store.handle(), Arc::clone(account_store));
	let ids = Arc::clone(account_store);
	let sink = Arc::clone(sink);
	drop(crate::webdav::alarms::scheduler::spawn(
		config.data_dir.clone(),
		Arc::clone(drain),
		Arc::new(move |account: &str| crate::webdav::alarms::enabled_for(&on.current(), account)),
		Arc::new(move |account: &str| ids.account_id(account)),
		Arc::new(move |account: &str| crate::webdav::alarms::owner_of(&owner, account)),
		Arc::new(move |message| {
			crate::util::blocking::may_block(|| sink.deliver(message))
				.map_err(|error| format!("{error:?}"))
		}),
	));
}

pub(super) struct Inputs<'a> {
	pub config: &'a Config,
	pub role: ServeRole,
	pub crypto: &'a crate::storage::MessageCrypto,
	pub sink: &'a Arc<dyn crate::smtp::sink::MessageSink>,
	pub spf_dns: &'a Arc<dyn crate::spf::DnsLookup>,
	pub metrics: &'a Arc<crate::metrics::Metrics>,
	/// The blocklist zones the health probe has paused.
	pub paused: crate::dnsbl::health::Paused,
	pub webhook: &'a Option<Arc<crate::webhook::Webhook>>,
	/// The DKIM rotations, made before the drop.
	pub rotations: Vec<tasks::Rotation>,
	pub evidence: &'a mut evidence::Evidence,
	pub reputation_pool: &'a Option<sqlx::PgPool>,
	pub known_network_window_secs: u64,
	/// The state of the API listeners, when there is one.
	pub api_state: &'a Option<crate::api::ApiState>,
}

pub(super) fn spawn(inputs: Inputs<'_>) -> std::io::Result<()> {
	let Inputs {
		config,
		role,
		crypto,
		sink,
		spf_dns,
		metrics,
		webhook,
		paused,
		rotations,
		evidence,
		reputation_pool,
		known_network_window_secs,
		api_state,
	} = inputs;
	evidence::spawn(evidence.tasks.take());
	tasks::spawn_dmarc_flush(config, Arc::clone(spf_dns), Arc::clone(sink))?;
	tasks::spawn_tlsrpt_reports(config, Arc::clone(spf_dns), Arc::clone(sink))?;
	for rotation in rotations {
		tokio::spawn(rotation);
	}
	if role.writes_dns() {
		tasks::dns_reconcile::spawn(config);
	}
	tasks::spawn_alert_engine(
		config,
		Arc::clone(metrics),
		webhook.as_ref().map(Arc::clone),
		Arc::new(crate::storage::FsSpool::open_with_crypto(
			&config.data_dir,
			crypto.clone(),
		)?),
	);
	if role != ServeRole::Certs {
		tasks::spawn_own_ip_blocklist(config, Arc::clone(metrics), paused);
		drop(crate::updates::task::spawn(config));
	}
	tasks::spawn_storage_maintenance(config, evidence.service.time(), crypto.clone());
	tasks::spawn_ban_sweep(reputation_pool.clone(), known_network_window_secs);
	if let Some(state) = api_state {
		tasks::spawn_remote_blob_upkeep(state.clone());
	}
	Ok(())
}

/// Start what has to be running before the queue worker and the listeners:
/// the release of held sends, and the search index, whose indexer writes under
/// the data directory and so waits for the privilege drop. The index stays off
/// unless `search.index` is on.
pub(super) fn start_before_mail(
	releaser: Arc<Releaser>,
	config: &Config,
	drain: &Arc<Drain>,
	crypto: &MessageCrypto,
) {
	undo::start(releaser);
	crate::search::set_enabled(config.search.index);
	if config.search.index {
		crate::search::indexer::spawn(Arc::clone(drain), config.data_dir.clone(), crypto.clone());
	} else {
		// Switched off: what an earlier run built does not stay on disk.
		let data_dir = config.data_dir.clone();
		tokio::task::spawn_blocking(move || crate::search::rebuild::purge_all(&data_dir));
	}
}

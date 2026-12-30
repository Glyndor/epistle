//! Construction of the [`SplitDelivery`] sink and its four delivery-path
//! companions: DKIM signer, SRS, webhook and ARC sealer. Pulled out of
//! `serve` because every feature that touches outbound mail added five
//! more lines to that file, and the cost belongs here, not at the top of
//! the startup flow.

use std::sync::Arc;

use crate::config::Config;
use crate::directory_store::DirectoryHandle;
use crate::metrics::Metrics;
use crate::storage::{MessageCrypto, SplitDelivery};

/// Everything `serve` needs after wiring the split delivery sink: the sink
/// itself, the default DKIM signer (consumed by the rotation task), the
/// optional webhook (consumed by the queue worker and the alert engine),
/// and the optional ARC sealer (consumed by each SMTP listener).
pub(in crate::cli) struct SplitCompanions {
	/// The split delivery sink, wrapped in an `Arc` by the caller.
	pub split: SplitDelivery,
	/// The default DKIM signer, present when `[dkim]` is configured.
	/// The rotation task replaces it.
	pub dkim_signer: Option<crate::dkim::ReloadableSigner>,
	/// The signer of each `[[dkim.domain]]` entry, shared with the sink:
	/// the rotation of each domain replaces its own.
	pub domain_signers: Vec<crate::dkim::DomainSigner>,
	/// The signer the sink signs with, present when `[dkim]` is configured:
	/// its per-domain overrides follow the hosted domains.
	pub per_domain: Option<crate::dkim::PerDomainSigner>,
	/// The SRS keys the sink signs forwarded mail with.
	pub srs: crate::storage::SrsSlot,
	/// The webhook dispatcher, present when `[webhook]` is configured.
	pub webhook: Option<Arc<crate::webhook::Webhook>>,
	/// The ARC sealer, present when `[arc]` is configured.
	pub arc_sealer: Option<Arc<crate::arc::sealer::ArcSealer>>,
	/// The evidence service and the class bindings.
	pub evidence: super::evidence::Evidence,
}

/// Load every per-domain DKIM override: the keys each domain's rotation
/// state names, or the entry's own keys for a domain that has not rotated
/// ([`crate::dkim::domain_rotate::active_keys`]). A bad path, an unreadable
/// key or a state that cannot be read stops the start, the same way a bad
/// configured `[dkim]` key does, so the misconfiguration cannot ship.
pub(in crate::cli) fn load_per_domain_signers(
	dkim: &crate::config::Dkim,
	data_dir: &std::path::Path,
) -> std::io::Result<Vec<crate::dkim::DomainSigner>> {
	let mut loaded = Vec::with_capacity(dkim.domain.len());
	for entry in &dkim.domain {
		loaded.push(load_domain_signer(
			entry,
			dkim.signature_expiry_secs,
			data_dir,
		)?);
	}
	Ok(loaded)
}

/// Load the signer of one `[[dkim.domain]]` entry, the way
/// [`load_per_domain_signers`] loads each. `expiry_secs` is the `[dkim]`
/// `signature_expiry_secs`, which every signer of the block shares.
pub(in crate::cli) fn load_domain_signer(
	entry: &crate::config::DkimDomain,
	expiry_secs: Option<u64>,
	data_dir: &std::path::Path,
) -> std::io::Result<crate::dkim::DomainSigner> {
	let active = crate::dkim::domain_rotate::active_keys(entry, data_dir)
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
	let mut signer = crate::dkim::Signer::load(&active.ed.selector, &active.ed.key_file)
		.map_err(std::io::Error::other)?
		.with_expiry(expiry_secs);
	if let Some(rsa) = &active.rsa {
		signer = signer
			.with_rsa(&rsa.selector, &rsa.key_file)
			.map_err(std::io::Error::other)?;
	}
	Ok(crate::dkim::DomainSigner {
		domain: entry.name.to_ascii_lowercase(),
		signer: crate::dkim::ReloadableSigner::new(Arc::new(signer)),
	})
}

/// Stop the start when two signing owners publish one public key. The
/// `[dkim]` default shared by several domains is not an error here: that is
/// how an install made before per-domain keys works until the operator runs
/// `epistle dkim split`.
fn refuse_shared_keys(config: &Config) -> std::io::Result<()> {
	let shared = crate::dkim::sharing::shared_public_keys(config)
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
	if shared.is_empty() {
		return Ok(());
	}
	Err(std::io::Error::new(
		std::io::ErrorKind::InvalidData,
		shared.join("; "),
	))
}

/// Build [`SplitDelivery`] and attach the DKIM signer, SRS, webhook, and
/// ARC sealer. Keep this order, because it is the order in which a bad
/// configuration stops the start: a missing `[dkim]` key before SRS, the
/// webhook and ARC are attempted, a bad webhook URL before ARC, and a bad
/// ARC key before the sink is returned.
pub(in crate::cli) fn build_split_with_companions(
	config: &Config,
	metrics: &Arc<Metrics>,
	directory: DirectoryHandle,
	crypto: MessageCrypto,
) -> std::io::Result<SplitCompanions> {
	let evidence = super::evidence::open(config, &crypto)?;
	let mut split = SplitDelivery::new_with_crypto(&config.data_dir, directory, crypto)?
		.with_quota(
			config
				.quota_bytes
				.unwrap_or(crate::imap::session::DEFAULT_QUOTA_BYTES),
		)
		.with_evidence(Arc::clone(&evidence.service))
		.with_folders(Arc::new(
			crate::imap::special_use::FolderPolicy::from_config(config),
		))
		.with_rules(config.rules.clone())
		.with_identification(crate::smtp::identification::Policy::from_config(config))
		.with_metrics(metrics.clone())
		.with_fbl(crate::reports::fbl::Fbl::from_config(config))
		.with_forwarding(Arc::new(crate::forwarding::Guard::from_config(
			config,
			Arc::new(crate::antispam::scopes::Scopes::from_config(config)),
		)));
	let mut dkim_signer: Option<crate::dkim::ReloadableSigner> = None;
	let mut domain_signers = Vec::new();
	let mut per_domain_signer = None;
	if let Some(dkim) = &config.dkim {
		// Two domains that publish one public key are refused before any
		// listener binds, the way a key that does not load is.
		refuse_shared_keys(config)?;
		if let Some(warning) = dkim.shared_default_warning(&config.domains, &config.domain_aliases)
		{
			tracing::warn!("{warning}");
		}
		let give_up = config
			.queue_give_up_secs
			.unwrap_or(crate::queue::schedule::DEFAULT_GIVE_UP_SECS);
		if let Some(warning) = dkim.expiry_shorter_than_queue_warning(give_up) {
			tracing::warn!("{warning}");
		}
		let active = crate::dkim::rotate::active_ed25519(dkim, &config.data_dir)
			.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
		let mut signer = crate::dkim::Signer::load(&active.selector, &active.key_file)
			.map_err(std::io::Error::other)?
			.with_expiry(dkim.signature_expiry_secs);
		let rsa = crate::dkim::rotate::active_rsa(dkim, &config.data_dir)
			.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
		if let Some(rsa) = rsa {
			signer = signer
				.with_rsa(&rsa.selector, &rsa.key_file)
				.map_err(std::io::Error::other)?;
		}
		let reloadable = crate::dkim::ReloadableSigner::new(Arc::new(signer));
		domain_signers = load_per_domain_signers(dkim, &config.data_dir)?;
		let per_domain =
			crate::dkim::PerDomainSigner::new(reloadable.clone(), domain_signers.clone());
		per_domain_signer = Some(per_domain.clone());
		split = split.with_signer(per_domain);
		dkim_signer = Some(reloadable);
	}
	if config.srs_enabled() {
		split = split.with_srs_keys(config.srs_keys(), config.hostname.clone());
	}
	// A destination the webhook client refuses leaves that webhook without a
	// poster and says so (`webhook::from_config`): the webhook is advisory,
	// and a configuration that loaded before the destination policy must
	// still start the server.
	let webhook = crate::webhook::from_config(config)
		.map(|webhook| Arc::new(webhook.with_metrics(metrics.clone())));
	if let Some(webhook) = &webhook {
		split = split.with_webhook(Arc::clone(webhook));
	}
	let arc_sealer = super::tasks::build_arc_sealer(config)?;
	if let Some(sealer) = &arc_sealer {
		split = split.with_arc_sealer(Arc::clone(sealer));
	}
	let srs = split.srs_slot();
	Ok(SplitCompanions {
		split,
		dkim_signer,
		domain_signers,
		per_domain: per_domain_signer,
		srs,
		webhook,
		arc_sealer,
		evidence,
	})
}

#[cfg(test)]
mod tests;

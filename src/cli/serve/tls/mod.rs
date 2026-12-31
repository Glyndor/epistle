//! TLS acceptor loading and ACME renewal setup. Pulled out of `serve`
//! because `[tls]` and `[acme]` together were a self-contained block of
//! startup wiring that grew every time a renewal or channel-binding knob
//! changed, and the cost belongs with the certificate plumbing.

use tokio_rustls::TlsAcceptor;

use std::sync::Arc;

use super::role::ServeRole;
use crate::acme::challenge::{ChallengeResponder, Dns01};
use crate::acme::http01::ChallengeStore;
use crate::acme::tlsalpn::AlpnChallengeStore;
use crate::config::{AcmeChallenge, Config};
use crate::tls::{ReloadableAcceptor, tls_server_end_point};

type Start<T> = Box<dyn FnOnce() -> T + Send>;

/// The tasks of the TLS setup, not yet started. They write under the data
/// directory (the ACME account key and pair, the TLSA state), so `serve`
/// starts them once the privileges are dropped.
#[derive(Default)]
pub(super) struct TlsTasks {
	watch: Option<Start<()>>,
	renewal: Option<Start<crate::acme::renew::Renewal>>,
}

impl TlsTasks {
	/// Start them. The ACME renewal loop is returned so shutdown can stop it,
	/// and the challenges it still has published are withdrawn before the
	/// process exits.
	pub(super) fn start(self) -> Option<crate::acme::renew::Renewal> {
		if let Some(watch) = self.watch {
			watch();
		}
		self.renewal.map(|renewal| renewal())
	}
}

/// TLS/ACME startup state: listener acceptors share one reloadable certificate
/// source, plus the SCRAM channel-binding hash.
pub(super) struct TlsStack {
	/// The shared TLS acceptor, whose certificate resolver observes renewal
	/// even when a listener retains its clone for the lifetime of the server.
	pub tls_acceptor: Option<TlsAcceptor>,
	/// The certificate reload handle used by the ACME renewal task.
	pub reloadable_tls: Option<ReloadableAcceptor>,
	/// SCRAM-SHA-256-PLUS channel binding hash; `None` when ACME is set.
	/// It follows a static certificate the operator replaces on disk.
	pub channel_binding: Option<crate::tls::EndPoint>,
	/// The certificate watcher and the ACME renewal loop, not yet started.
	pub tasks: TlsTasks,
}

/// Load the TLS acceptor, build the reloadable variant, compute the
/// SCRAM channel-binding hash, and prepare the ACME renewal task when one
/// is configured. Failures propagate through `?` so a missing or
/// malformed `[tls]` section stops the start.
#[cfg(test)]
pub(super) fn build_tls(
	config: &Config,
	challenge_store: ChallengeStore,
) -> std::io::Result<TlsStack> {
	let mut stack = build_tls_for(config, challenge_store, ServeRole::All)?;
	// The tests of the stack run with no drop to wait for.
	drop(std::mem::take(&mut stack.tasks).start());
	Ok(stack)
}

/// [`build_tls`] for a process running `role`. With [`ServeRole::Mail`] the
/// certificates container renews: this process reloads the ACME pair when
/// its files change, and neither places an order nor touches DNS.
pub(super) fn build_tls_for(
	config: &Config,
	challenge_store: ChallengeStore,
	role: ServeRole,
) -> std::io::Result<TlsStack> {
	// TLS is loaded once and shared; failure to load is fatal (fail closed).
	// The certificate comes from the shared resolver: after a restart the
	// persisted ACME pair must win over the bootstrap one.
	let served = crate::tls::served_tls(config);
	let tls_acceptor = match &served {
		Some(served) => Some(crate::tls::acceptor(&served.tls).map_err(std::io::Error::other)?),
		None => None,
	};
	// Every listener clone must retain the same certificate resolver. With
	// TLS-ALPN-01 that resolver also answers the CA's `acme-tls/1` handshake.
	let alpn_store = config
		.acme
		.as_ref()
		.filter(|acme| acme.challenge == AcmeChallenge::TlsAlpn01 && role.renews_certificates())
		.map(|_| Arc::new(AlpnChallengeStore::new()));
	let reloadable_tls = tls_acceptor.map(|acceptor| match &alpn_store {
		Some(store) => ReloadableAcceptor::with_acme_alpn(acceptor, store.clone()),
		None => ReloadableAcceptor::new(acceptor),
	});
	let tls_acceptor = reloadable_tls.as_ref().map(ReloadableAcceptor::current);
	// What the metrics report as the certificate in service.
	if let (Some(served), Some(reloadable)) = (&served, &reloadable_tls)
		&& let Ok(leaf) = crate::tls::leaf_cert_der(&served.tls.cert_file)
	{
		reloadable.record_in_service(leaf);
	}

	// SCRAM-SHA-256-PLUS channel binding (tls-server-end-point). Offered only
	// with a static [tls] certificate: under ACME the certificate is reloaded at
	// runtime, which would make a fixed hash stale, so -PLUS stays off there and
	// clients fall back to plain SCRAM.
	let channel_binding = match (&config.tls, &config.acme) {
		(Some(tls), None) => tls_server_end_point(tls).map(crate::tls::EndPoint::new),
		_ => None,
	};

	let mut tasks = TlsTasks::default();

	// The operator's own pair: pick a replaced pair up without a restart,
	// keep the channel binding with it, and republish its TLSA record.
	if watches_files(config)
		&& let (Some(tls), Some(reloadable)) = (&config.tls, &reloadable_tls)
	{
		let mut watcher = crate::tls::watch::CertWatcher::new(tls.clone(), reloadable.clone())
			.with_note(&config.data_dir);
		if let Some(end_point) = &channel_binding {
			watcher = watcher.with_end_point(end_point.clone());
		}
		if publishes_tlsa(role) && !skips_tlsa(config) {
			// Built again at every tick of the watcher.
			let provider = config
				.dns
				.build_for_host(&config.hostname)
				.map(|provider| super::tasks::dns_reconcile::live_provider(config, provider));
			let (hostname, data_dir) = (config.hostname.clone(), config.data_dir.clone());
			tasks.watch = Some(Box::new(move || {
				tokio::spawn(crate::tls::watch::run(
					watcher, provider, hostname, data_dir,
				));
			}));
		} else {
			// The mail role neither publishes TLSA nor writes the TLSA state
			// in data_dir: the certificates container reads that state, and
			// it must not act on anything this process could have written.
			// The same holds when the configuration skips the TLSA record:
			// nothing is published, so nothing is owed either.
			tasks.watch = Some(Box::new(move || {
				tokio::spawn(crate::tls::watch::follow(watcher));
			}));
		}
	}

	// The certificates container renews and writes the ACME pair; this
	// process presents whatever valid pair those files hold.
	if follows_acme_files(config, role) {
		match &reloadable_tls {
			Some(reloadable) => {
				let acme = crate::config::Tls {
					cert_file: crate::acme::renew::cert_path(&config.data_dir),
					key_file: crate::acme::renew::key_path(&config.data_dir),
					client_ca: config.tls.as_ref().and_then(|tls| tls.client_ca.clone()),
				};
				let watcher = crate::tls::watch::CertWatcher::new(acme, reloadable.clone());
				tasks.watch = Some(Box::new(move || {
					tokio::spawn(crate::tls::watch::follow(watcher));
				}));
			}
			None => tracing::warn!(
				"[acme] is configured but no certificate is in service; nothing to reload until one is"
			),
		}
	} else if let Some(acme) = &config.acme {
		// ACME automatic renewal: publish the certificate to every TLS
		// listener. Requires a [tls] bootstrap certificate to reload into.
		match &reloadable_tls {
			Some(reloadable) => {
				// When a DNS provider is configured, refresh the TLSA record on
				// every certificate rotation. The configuration may skip the
				// record: then the rotation publishes nothing.
				// One provider for the challenge and the TLSA record, built
				// again at every pass of the renewal loop.
				let dns = config
					.dns
					.build_for_host(&config.hostname)
					.map(|provider| super::tasks::dns_reconcile::live_provider(config, provider));
				let tlsa = match &dns {
					Some(dns) if !skips_tlsa(config) => Some((
						Arc::clone(dns) as Arc<dyn crate::dns::provider::DnsProvider>,
						config.hostname.clone(),
					)),
					_ => None,
				};
				let responder = responder(config, challenge_store, alpn_store, dns.clone())?;
				let (acme, data_dir, reloadable) =
					(acme.clone(), config.data_dir.clone(), reloadable.clone());
				tasks.renewal = Some(Box::new(move || {
					crate::acme::renew::Renewal::spawn(|stop| {
						crate::acme::renew::run(
							crate::acme::renew::RenewalJob {
								directory_url: acme.directory_url,
								contacts: acme.contacts,
								domains: acme.domains,
								responder,
								account_key: crate::acme::renew::account_key_path(&data_dir),
								data_dir,
								reloadable: Some(reloadable),
								renew_before_days: u64::from(acme.renew_before_days),
								tlsa,
								dns,
							},
							stop,
						)
					})
				}));
			}
			None => tracing::warn!("[acme] is configured but [tls] is not; skipping ACME renewal"),
		}
	}

	Ok(TlsStack {
		tls_acceptor,
		reloadable_tls,
		channel_binding,
		tasks,
	})
}

/// Whether the certificate files are watched and reloaded when they change:
/// a `[tls]` pair that no `[acme]` manages, which the operator renews by
/// replacing the files.
pub(super) fn watches_files(config: &Config) -> bool {
	config.tls.is_some() && config.acme.is_none()
}

/// Whether a reloaded static pair has its TLSA record published, and the
/// TLSA state in data_dir written, by this process. Never by the mail role:
/// the certificates container acts on that state.
pub(super) fn publishes_tlsa(role: ServeRole) -> bool {
	role.writes_dns()
}

/// Whether this process reloads the ACME pair another process writes: the
/// listeners of a stack whose certificates container renews.
pub(super) fn follows_acme_files(config: &Config, role: ServeRole) -> bool {
	config.acme.is_some() && role == ServeRole::Mail
}

/// Whether the configuration skips the TLSA record. The DANE association
/// belongs to the `tlsa` group, so a configuration that skips it publishes
/// no TLSA record, not on a certificate rotation either. The group is in
/// the set while the operator has not said the zone is signed.
pub(super) fn skips_tlsa(config: &Config) -> bool {
	config
		.skip_set()
		.contains(crate::dns::skip::SkipGroup::Tlsa)
}

/// The responder for the configured `[acme] challenge`. Validation already
/// refused a dns-01 without a publishing `[dns]` provider; a provider whose
/// credentials cannot be loaded still stops the start here (fail closed).
fn responder(
	config: &Config,
	http01: ChallengeStore,
	alpn: Option<Arc<AlpnChallengeStore>>,
	dns: Option<Arc<crate::dns::provider::live::LiveProvider>>,
) -> std::io::Result<Arc<dyn ChallengeResponder>> {
	let challenge = config.acme.as_ref().map(|acme| acme.challenge);
	match (challenge, alpn) {
		(Some(AcmeChallenge::TlsAlpn01), Some(store)) => Ok(Arc::new(store)),
		(Some(AcmeChallenge::Dns01), _) => {
			let provider: Arc<dyn crate::dns::provider::DnsProvider> = dns.ok_or_else(|| {
				std::io::Error::other(
					"[acme] challenge = \"dns-01\": the [dns] provider could not be built (check its credentials)",
				)
			})?;
			let visibility = crate::acme::dns01_authoritative::AuthoritativeTxt::from_system()?;
			// The journal lets the next start withdraw a record this run
			// could not, when it stops before its withdrawal finished.
			let journal = crate::acme::challenge::journal_path(&config.data_dir);
			Ok(Arc::new(
				Dns01::new(provider, Arc::new(visibility)).with_journal(journal),
			))
		}
		_ => Ok(Arc::new(http01)),
	}
}

#[cfg(test)]
mod tests;

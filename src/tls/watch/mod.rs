//! Picking up an operator's own certificate when its files change.
//!
//! Without `[acme]` the `[tls]` pair is the operator's: certbot, a
//! Cloudflare origin certificate or a hand-made one, replaced on disk when
//! it is renewed. [`CertWatcher`] compares the files' stamps, loads a
//! changed pair, checks that the chain parses and that the key belongs to
//! the certificate, and only then swaps it into the shared
//! [`ReloadableAcceptor`] every listener resolves through. A pair that does
//! not load, half written or mismatched, is refused and the certificate in
//! service stays. A file that cannot be read is tried again at every look,
//! since a permission change alters nothing the stamps see. The refusal is
//! left in `data_dir` for `epistle status`, which may run as a user who can
//! read what the server cannot.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::https::{Stamp, stamp};
use super::{EndPoint, ReloadableAcceptor, TlsError, end_point_of};
use crate::config::Tls;

/// How often the files are looked at.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(60);

/// Where a refused pair is left for `epistle status`, under `data_dir`.
pub(crate) fn refusal_note(data_dir: &Path) -> PathBuf {
	data_dir.join("tls-reload.error")
}

/// Watches the `[tls]` certificate and key files.
pub struct CertWatcher {
	tls: Tls,
	reloadable: ReloadableAcceptor,
	end_point: Option<EndPoint>,
	/// The chain (PEM) of the pair in service: the one that passed
	/// validation, which is not always the one on disk.
	served_chain: Option<String>,
	/// The stamps of the pair in service.
	loaded: Option<(Stamp, Stamp)>,
	/// The stamps of the last pair refused, so it is reported once.
	refused: Option<(Stamp, Stamp)>,
	/// The file a refusal is left in.
	note: Option<PathBuf>,
}

/// What one look at the files found.
#[derive(Debug, PartialEq, Eq)]
pub enum Polled {
	/// The files are the ones in service, or a pair already refused.
	Unchanged,
	/// A new pair was validated and is now in service; carries its chain.
	Reloaded {
		/// The certificate chain (PEM) now presented.
		chain_pem: String,
	},
	/// The files changed but do not form a usable pair; the certificate in
	/// service stays. Carries the reason.
	Refused(String),
}

impl CertWatcher {
	/// Watch `tls`, whose pair `reloadable` presents now.
	pub fn new(tls: Tls, reloadable: ReloadableAcceptor) -> Self {
		let loaded = stamps(&tls).ok();
		let served_chain = load_pair(&tls).ok().map(|pair| pair.chain_pem);
		CertWatcher {
			served_chain,
			tls,
			reloadable,
			end_point: None,
			loaded,
			refused: None,
			note: None,
		}
	}

	/// Leave each refusal in `data_dir` until the files load again. A note
	/// from an earlier run is removed when the pair loaded at start.
	pub fn with_note(mut self, data_dir: &Path) -> Self {
		self.note = Some(refusal_note(data_dir));
		if self.served_chain.is_some() {
			self.clear_note();
		}
		self
	}

	fn leave_note(&self, reason: &str) {
		let Some(note) = &self.note else { return };
		if std::fs::read_to_string(note).is_ok_and(|left| left == reason) {
			return;
		}
		if let Err(error) = crate::storage::write_secret(note, reason.as_bytes()) {
			tracing::warn!(%error, "cannot record the refused certificate for epistle status");
		}
	}

	fn clear_note(&self) {
		let Some(note) = &self.note else { return };
		if let Err(error) = std::fs::remove_file(note)
			&& error.kind() != std::io::ErrorKind::NotFound
		{
			tracing::warn!(%error, "cannot remove the record of a refused certificate");
		}
	}

	/// Also keep this channel binding in step with the certificate.
	pub fn with_end_point(mut self, end_point: EndPoint) -> Self {
		self.end_point = Some(end_point);
		self
	}

	/// The chain (PEM) of the certificate in service, `None` when the pair
	/// at start did not load. A pair on disk that was refused is not it.
	pub fn served_chain(&self) -> Option<&str> {
		self.served_chain.as_deref()
	}

	/// Look at the files once: swap a changed, valid pair in, refuse a
	/// changed pair that does not load.
	pub fn poll(&mut self) -> Polled {
		let polled = self.look();
		match &polled {
			Polled::Refused(reason) => self.leave_note(reason),
			Polled::Reloaded { .. } => self.clear_note(),
			Polled::Unchanged if self.refused.is_none() => self.clear_note(),
			Polled::Unchanged => {}
		}
		polled
	}

	fn look(&mut self) -> Polled {
		let current = match stamps(&self.tls) {
			Ok(current) => current,
			Err(error) => return Polled::Refused(error.to_string()),
		};
		if self.loaded.as_ref() == Some(&current) {
			self.refused = None;
			return Polled::Unchanged;
		}
		if self.refused.as_ref() == Some(&current) {
			return Polled::Unchanged;
		}
		match load_pair(&self.tls) {
			Ok(pair) => {
				self.reloadable
					.reload(pair.acceptor, Some(pair.leaf.clone()));
				if let Some(end_point) = &self.end_point {
					end_point.set(end_point_of(&pair.leaf));
				}
				self.loaded = Some(current);
				self.refused = None;
				self.served_chain = Some(pair.chain_pem.clone());
				Polled::Reloaded {
					chain_pem: pair.chain_pem,
				}
			}
			Err(error) => {
				// A file that cannot be read is tried again: access can be
				// granted without the stamps changing.
				self.refused = (!matches!(error, TlsError::Read { .. })).then_some(current);
				Polled::Refused(error.to_string())
			}
		}
	}
}

/// Look at the files every [`WATCH_INTERVAL`] for the life of the server.
/// A reloaded certificate gets its TLSA record republished through
/// `provider`, or a warning with the value to publish by hand. A
/// publication the provider refused is kept in `data_dir` and retried on
/// the ticks that follow, whether or not the files changed again; a refused
/// pair is logged once and the certificate in service stays.
pub async fn run(
	mut watcher: CertWatcher,
	provider: Option<std::sync::Arc<crate::dns::provider::live::LiveProvider>>,
	hostname: String,
	data_dir: std::path::PathBuf,
) {
	// The chain in service, whose TLSA value is the one a reload replaces.
	let mut previous = watcher.served_chain().map(str::to_string);
	let mut ticker = tokio::time::interval(WATCH_INTERVAL);
	// The first tick is immediate and the files were just loaded.
	ticker.tick().await;
	// The refusal already logged, so that it is logged once.
	let mut reported: Option<String> = None;
	loop {
		ticker.tick().await;
		// The provider is built once per tick, so a credential that changed
		// is picked up without a restart.
		if let Some(provider) = &provider {
			provider.refresh_or_keep("TLSA record of the [tls] certificate");
		}
		let target = crate::dns::tlsa::Target {
			provider: provider
				.as_deref()
				.map(|provider| provider as &dyn crate::dns::provider::DnsProvider),
			hostname: &hostname,
			data_dir: &data_dir,
		};
		match watcher.poll() {
			Polled::Unchanged => {
				if let Some(chain) = watcher.served_chain()
					&& let Some(outcome) =
						crate::dns::tlsa::retry_due(&target, chain, epoch_secs()).await
				{
					crate::dns::tlsa::log_outcome(&outcome, &hostname);
				}
			}
			Polled::Reloaded { chain_pem } => {
				tracing::info!(
					"the [tls] certificate files changed; the new certificate is in service"
				);
				let outcome = crate::dns::tlsa::refresh(
					&target,
					&chain_pem,
					previous.as_deref(),
					epoch_secs(),
				)
				.await;
				previous = Some(chain_pem);
				reported = None;
				crate::dns::tlsa::log_outcome(&outcome, &hostname);
			}
			Polled::Refused(reason) => {
				if reported.as_ref() != Some(&reason) {
					tracing::warn!(
						%reason,
						"the [tls] certificate files changed but are not a usable pair; the previous certificate stays in service",
					);
					reported = Some(reason);
				}
			}
		}
	}
}

/// Look at the files every [`WATCH_INTERVAL`] for the life of the server and
/// swap a changed, valid pair in, publishing nothing.
///
/// `mail` runs this when the certificates container writes the ACME pair:
/// that container refreshes the TLSA record, and `mail` holds no DNS
/// credential. Files that cannot be read yet (nothing issued) and a pair
/// that does not load are each reported once, not on every tick, and the
/// certificate in service stays.
pub async fn follow(mut watcher: CertWatcher) {
	let mut ticker = tokio::time::interval(WATCH_INTERVAL);
	// The first tick is immediate and the files were just loaded.
	ticker.tick().await;
	let mut reported: Option<String> = None;
	loop {
		ticker.tick().await;
		if let Some(line) = followed(watcher.poll(), &mut reported) {
			match line {
				Followed::Reloaded => tracing::info!(
					"the certificate files the certificates container writes changed; the new certificate is in service"
				),
				Followed::Refused(reason) => tracing::warn!(
					%reason,
					"the certificate files the certificates container writes are not a usable pair; the previous certificate stays in service",
				),
			}
		}
	}
}

/// A line [`follow`] logs.
#[derive(Debug, PartialEq, Eq)]
pub enum Followed {
	/// A new pair is in service.
	Reloaded,
	/// The files do not form a usable pair; carries the reason.
	Refused(String),
}

/// What one look reports, given the refusal already `reported`: a new pair
/// always, a refusal only when its reason differs from the last one.
pub fn followed(polled: Polled, reported: &mut Option<String>) -> Option<Followed> {
	match polled {
		Polled::Unchanged => None,
		Polled::Reloaded { .. } => {
			*reported = None;
			Some(Followed::Reloaded)
		}
		Polled::Refused(reason) => {
			if reported.as_deref() == Some(reason.as_str()) {
				return None;
			}
			*reported = Some(reason.clone());
			Some(Followed::Refused(reason))
		}
	}
}

fn epoch_secs() -> u64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|elapsed| elapsed.as_secs())
		.unwrap_or(0)
}

fn stamps(tls: &Tls) -> Result<(Stamp, Stamp), TlsError> {
	let of = |path: &Path| stamp(path).map_err(|source| TlsError::read(path, source));
	Ok((of(&tls.cert_file)?, of(&tls.key_file)?))
}

/// A pair that loaded: the acceptor presenting it, its chain as read and
/// its leaf (DER).
struct Pair {
	acceptor: tokio_rustls::TlsAcceptor,
	chain_pem: String,
	leaf: Vec<u8>,
}

/// Read the pair once and validate it: every certificate of the chain
/// parses as X.509, and rustls accepts the key for the leaf (it refuses a
/// key that does not match). The bytes validated are the bytes returned,
/// so the TLSA record is computed from the certificate that is served.
fn load_pair(tls: &Tls) -> Result<Pair, TlsError> {
	let read = |path: &Path| std::fs::read(path).map_err(|source| TlsError::read(path, source));
	let (cert_bytes, key_bytes) = (read(&tls.cert_file)?, read(&tls.key_file)?);
	let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
		.collect::<Result<_, _>>()
		.map_err(|error| TlsError::Invalid(error.to_string()))?;
	let leaf = certs
		.first()
		.ok_or_else(|| TlsError::NoCertificates(tls.cert_file.display().to_string()))?
		.as_ref()
		.to_vec();
	for cert in &certs {
		use x509_parser::prelude::FromDer;
		x509_parser::certificate::X509Certificate::from_der(cert.as_ref()).map_err(|_| {
			TlsError::Invalid("a certificate in the chain does not parse".to_string())
		})?;
	}
	let key = PrivateKeyDer::from_pem_slice(&key_bytes)
		.map_err(|_| TlsError::NoPrivateKey(tls.key_file.display().to_string()))?;
	super::ensure_crypto_provider();
	let config = super::server_config(certs, key, tls.client_ca.as_deref())?;
	let chain_pem = String::from_utf8(cert_bytes)
		.map_err(|_| TlsError::Invalid("the certificate file is not text".to_string()))?;
	Ok(Pair {
		acceptor: tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)),
		chain_pem,
		leaf,
	})
}

#[cfg(test)]
mod tests;

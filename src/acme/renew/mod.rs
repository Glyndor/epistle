//! ACME renewal: persist the account key and issued certificate, decide when
//! to renew, and hot-reload the TLS acceptor with a fresh certificate.
//!
//! This is the I/O glue tying the (unit-tested) ACME client, the challenge
//! responder, certificate persistence and the reloadable acceptor together; it
//! is excluded from the no-network coverage gate. The pure decision
//! (`needs_renewal`) and key persistence are tested.

use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use super::challenge::ChallengeResponder;
use super::client::{AcmeClient, AcmeError};
use super::jws::AccountKey;
use super::renew_request::{Backoff, Issuer, Outcome, cycle};
use super::transport::HttpTransport;
use crate::tls::ReloadableAcceptor;
use crate::util::blocking::may_block;

mod issued;
mod stop;
pub use stop::{Renewal, StopSignal};

/// How often the loop wakes: often enough to serve an operator's renewal
/// request promptly; scheduled failures back off for much longer.
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Where the account key lives when the process that serves mail also
/// renews: next to the certificate under `<data_dir>/acme`.
pub(crate) fn account_key_path(data_dir: &Path) -> PathBuf {
	pair_dir(data_dir).join("account.key")
}
/// The directory the issued pair and the renewal request files live in.
pub(crate) fn pair_dir(data_dir: &Path) -> PathBuf {
	data_dir.join("acme")
}
pub(crate) fn cert_path(data_dir: &Path) -> PathBuf {
	pair_dir(data_dir).join("cert.pem")
}
pub(crate) fn key_path(data_dir: &Path) -> PathBuf {
	pair_dir(data_dir).join("key.pem")
}
/// The directory the pair kept before the one in place lives in. Its two
/// files are replaced together, by renaming a staging directory over it.
fn previous_dir(data_dir: &Path) -> PathBuf {
	pair_dir(data_dir).join("prev")
}
/// The certificate of the pair kept before the one in place was replaced.
/// The server presents this pair when the one in place is not usable.
pub(crate) fn previous_cert_path(data_dir: &Path) -> PathBuf {
	previous_dir(data_dir).join("cert.pem")
}
/// The key of the pair kept before the one in place was replaced.
pub(crate) fn previous_key_path(data_dir: &Path) -> PathBuf {
	previous_dir(data_dir).join("key.pem")
}
/// Whether the pair kept before the one in place is a certificate an
/// authority issued and that has not expired, so the server may present it.
pub(crate) fn previous_pair_is_issued(data_dir: &Path) -> bool {
	matches!(
		certificate_state(&previous_cert_path(data_dir), &previous_key_path(data_dir)),
		CertificateState::Issued(expires) if expires > now_secs()
	)
}

/// Load the persisted account key, or generate and persist a new one.
pub fn load_or_create_account_key(data_dir: &Path) -> Result<AccountKey, AcmeError> {
	load_or_create_account_key_at(&account_key_path(data_dir))
}

/// [`load_or_create_account_key`] for a key kept at `path`. The certificates
/// container reads its key from a read-only mount outside data_dir, where a
/// missing key cannot be created and the write fails instead.
///
/// Only a missing key is created. A key that is there is read as it is,
/// through the descriptor it was opened with, without following a symlink
/// (`read_unshared` in `storage::unshared`). Any other
/// read error is an error, never a new key: a new key is a new ACME account,
/// which the authority rate limits and the operator cannot recover.
pub fn load_or_create_account_key_at(path: &Path) -> Result<AccountKey, AcmeError> {
	let path = path.to_path_buf();
	match crate::storage::unshared::read_unshared(&path) {
		Ok(Some(bytes)) => {
			let encoded = String::from_utf8(bytes).map_err(|_| {
				AcmeError::Protocol(format!(
					"the ACME account key {} is not text",
					path.display()
				))
			})?;
			let der = B64
				.decode(encoded.trim())
				.map_err(|e| AcmeError::Protocol(format!("account key: {e}")))?;
			return AccountKey::from_pkcs8(&der).map_err(|e| AcmeError::Protocol(e.to_string()));
		}
		// Nothing there: the key is created below.
		Ok(None) => {}
		Err(error) => {
			return Err(AcmeError::Transport(format!(
				"reading the ACME account key {}: {error}",
				path.display()
			)));
		}
	}
	let (key, der) = AccountKey::generate().map_err(|e| AcmeError::Protocol(e.to_string()))?;
	if let Some(parent) = path.parent() {
		fs::create_dir_all(parent).map_err(|e| AcmeError::Transport(e.to_string()))?;
	}
	crate::storage::write_secret(&path, B64.encode(&der).as_bytes())
		.map_err(|e| AcmeError::Transport(e.to_string()))?;
	Ok(key)
}

/// Whether the ACME pair is usable and what its leaf certificate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertificateState {
	/// The certificate or key cannot be loaded, parsed, or used together.
	Unusable,
	/// A certificate an authority issued, with the second its
	/// validity ends.
	Issued(u64),
	/// A certificate that is its own issuer: nobody vouches for it.
	SelfIssued,
}

/// Whether a certificate should be (re)issued now: an unusable ACME pair,
/// a self-issued certificate, or a certificate within `renew_before_days`
/// of its X.509 expiry.
///
/// Pair usability uses the same TLS check as the served certificate selection.
/// A self-issued certificate is due however far its expiry is: it is a
/// placeholder rather than a certificate issued by an authority.
pub fn needs_renewal(data_dir: &Path, renew_before_days: u64, now_secs: u64) -> bool {
	match certificate_state(&cert_path(data_dir), &key_path(data_dir)) {
		CertificateState::Unusable | CertificateState::SelfIssued => true,
		CertificateState::Issued(expires) => {
			let window = renew_before_days.saturating_mul(86_400);
			now_secs >= expires.saturating_sub(window)
		}
	}
}

/// Check the ACME pair and classify its leaf certificate.
fn certificate_state(path: &Path, key_path: &Path) -> CertificateState {
	use rustls_pki_types::CertificateDer;
	use rustls_pki_types::pem::PemObject;
	use x509_parser::prelude::FromDer;

	if !crate::tls::usable_pair(path, key_path) {
		return CertificateState::Unusable;
	}

	// The leaf is first in the persisted ACME certificate chain.
	let Ok(der) = CertificateDer::from_pem_file(path) else {
		return CertificateState::Unusable;
	};
	let Ok((_, cert)) = x509_parser::certificate::X509Certificate::from_der(der.as_ref()) else {
		return CertificateState::Unusable;
	};
	// The issuer is the subject: the certificate signed itself.
	// A certificate an authority issued names that authority as its
	// issuer, so the two differ.
	if cert.issuer().as_raw() == cert.subject().as_raw() {
		return CertificateState::SelfIssued;
	}
	CertificateState::Issued(u64::try_from(cert.validity().not_after.timestamp()).unwrap_or(0))
}

fn now_secs() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

/// Put an issued pair in place. The pair is judged first, as a TLS acceptor
/// built from the bytes in memory: a chain the key does not belong to, or one
/// that does not parse, is refused while the files on disk and the acceptor
/// in use are still the previous good pair. Only then is the pair in place
/// kept as the previous pair, and the two files are replaced, each through a
/// temporary file and a rename, and the acceptor swapped. Without an acceptor
/// (the certificates container serves nothing) the files are the whole
/// result: the server that presents them picks them up from disk.
fn install(
	data_dir: &Path,
	chain: &str,
	key_pem: &str,
	reloadable: Option<&ReloadableAcceptor>,
) -> Result<(), AcmeError> {
	let acceptor = crate::tls::acceptor_from_pem(chain.as_bytes(), key_pem.as_bytes())
		.map_err(|e| AcmeError::Protocol(e.to_string()))?;
	fs::create_dir_all(data_dir.join("acme")).map_err(|e| AcmeError::Transport(e.to_string()))?;
	keep_previous(data_dir)?;
	// The chain is public and keeps 0644; the key is a secret and keeps
	// 0600. Both go through a unique staging file that is removed when
	// the write fails, so a failed renewal leaves no copy of the key
	// beside the pair.
	crate::storage::write_with_mode(&cert_path(data_dir), chain.as_bytes(), 0o644)
		.map_err(|e| AcmeError::Transport(e.to_string()))?;
	crate::storage::write_secret(&key_path(data_dir), key_pem.as_bytes())
		.map_err(|e| AcmeError::Transport(e.to_string()))?;
	if let Some(reloadable) = reloadable {
		use rustls_pki_types::CertificateDer;
		use rustls_pki_types::pem::PemObject;

		let leaf = CertificateDer::pem_slice_iter(chain.as_bytes())
			.next()
			.and_then(Result::ok)
			.map(|leaf| leaf.as_ref().to_vec());
		reloadable.reload(acceptor, leaf);
	}
	Ok(())
}

/// Judge an issued chain for `domains` at `now`, then put it in place. A chain
/// that is not the certificate the order asked for is refused before anything
/// is written, so the pair in use stays in service.
fn install_issued(
	data_dir: &Path,
	chain: &str,
	key_pem: &str,
	domains: &[String],
	reloadable: Option<&ReloadableAcceptor>,
	now: u64,
) -> Result<(), AcmeError> {
	issued::check_issued(chain, domains, now)?;
	install(data_dir, chain, key_pem, reloadable)
}

/// Copy the pair in place to the previous-pair directory before a new pair is
/// written. Only a certificate an authority issued is kept: a placeholder
/// nobody vouches for, or a pair that does not load, is not something to fall
/// back to, and it would overwrite the last good pair kept there. The pair in
/// place is left as it is, so a stop before the new pair is written leaves it
/// in service.
fn keep_previous(data_dir: &Path) -> Result<(), AcmeError> {
	let (cert, key) = (cert_path(data_dir), key_path(data_dir));
	if !matches!(certificate_state(&cert, &key), CertificateState::Issued(_)) {
		return Ok(());
	}
	let cert_pem = fs::read(&cert).map_err(|e| AcmeError::Transport(e.to_string()))?;
	let key_pem = fs::read(&key).map_err(|e| AcmeError::Transport(e.to_string()))?;
	let staging = pair_dir(data_dir).join("prev.staging");
	replace_previous(&staging, &previous_dir(data_dir), &cert_pem, &key_pem)
		.and_then(|()| fs::File::open(pair_dir(data_dir))?.sync_all())
		.map_err(|e| AcmeError::Transport(e.to_string()))
}

/// Write the pair into a new directory at `staging`, then put that directory
/// in place of `previous`. The two files of the kept pair therefore change
/// together: a stop leaves the pair kept before or the one just copied, never
/// the certificate of one beside the key of the other. The pair kept before is
/// moved aside to a backup first, so a failure of the swap puts it back. A
/// failure removes the staging copy, so no copy of the key is left beside the
/// pair.
fn replace_previous(
	staging: &Path,
	previous: &Path,
	cert_pem: &[u8],
	key_pem: &[u8],
) -> std::io::Result<()> {
	let backup = previous.with_extension("old");
	let result = settle_backup(previous, &backup)
		.and_then(|()| remove_path_if_present(staging))
		.and_then(|()| fs::create_dir(staging))
		.and_then(|()| crate::storage::write_with_mode(&staging.join("cert.pem"), cert_pem, 0o644))
		.and_then(|()| crate::storage::write_secret(&staging.join("key.pem"), key_pem))
		.and_then(|()| put_in_place(staging, previous, &backup));
	if result.is_err() {
		let _ = remove_path_if_present(staging);
	}
	result
}

/// Put the staged directory at `staging` in place of `previous`. The kept
/// pair is moved to `backup` first; when the staged directory cannot be put
/// in its place, the kept pair is moved back, so a failure leaves it as it was.
fn put_in_place(staging: &Path, previous: &Path, backup: &Path) -> std::io::Result<()> {
	if exists(previous) {
		fs::rename(previous, backup)?;
	}
	match fs::rename(staging, previous) {
		Ok(()) => {
			let _ = remove_path_if_present(backup);
			Ok(())
		}
		Err(error) => {
			if exists(backup) {
				let _ = fs::rename(backup, previous);
			}
			Err(error)
		}
	}
}

/// Settle a backup a stop left behind: it is the kept pair when the kept pair
/// is missing, and a copy that is no longer needed when it is there.
fn settle_backup(previous: &Path, backup: &Path) -> std::io::Result<()> {
	if !exists(backup) {
		return Ok(());
	}
	if exists(previous) {
		let _ = remove_path_if_present(backup);
		Ok(())
	} else {
		fs::rename(backup, previous)
	}
}

fn exists(path: &Path) -> bool {
	fs::symlink_metadata(path).is_ok()
}

/// Remove what is at `path`, a directory with its files or a single file,
/// when there is something there.
fn remove_path_if_present(path: &Path) -> std::io::Result<()> {
	match fs::symlink_metadata(path) {
		Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
		Ok(_) => fs::remove_file(path),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
		Err(error) => Err(error),
	}
}

/// A DNS provider plus the mail hostname, used to refresh the DANE TLSA record
/// when the certificate rotates.
pub type TlsaPublisher = (
	std::sync::Arc<dyn crate::dns::provider::DnsProvider>,
	String,
);

/// Everything the renewal loop needs: the order it places, where the pair
/// and the account key live, and who learns about a new certificate.
pub struct RenewalJob {
	/// The CA's ACME directory URL.
	pub directory_url: String,
	/// Account contact addresses.
	pub contacts: Vec<String>,
	/// Names the certificate covers.
	pub domains: Vec<String>,
	/// Answers the CA's challenge.
	pub responder: std::sync::Arc<dyn ChallengeResponder>,
	/// The directory whose `acme/` holds the pair and the request files.
	pub data_dir: PathBuf,
	/// The account key file, created when absent and writable.
	pub account_key: PathBuf,
	/// The acceptor a new pair is swapped into, `None` when the process
	/// presents no certificate itself.
	pub reloadable: Option<ReloadableAcceptor>,
	/// Days before expiry to renew.
	pub renew_before_days: u64,
	/// Where the TLSA record of a new certificate is published.
	pub tlsa: Option<TlsaPublisher>,
	/// The DNS provider the challenge and the TLSA record write through,
	/// built again at the start of every pass of the loop, when there is
	/// one.
	pub dns: Option<std::sync::Arc<crate::dns::provider::live::LiveProvider>>,
}

/// Run one issuance: register, obtain a certificate through the configured
/// challenge, persist it, hot-reload the acceptor when there is one, and
/// (when a DNS provider is configured) refresh the TLSA record for the new
/// certificate.
async fn issue(renewal: &RenewalJob) -> Result<(), AcmeError> {
	let data_dir = renewal.data_dir.as_path();
	let transport = HttpTransport::new()?;
	let key = may_block(|| load_or_create_account_key_at(&renewal.account_key))?;
	let client = AcmeClient::connect(transport, key, &renewal.directory_url).await?;
	client.register(&renewal.contacts).await?;
	let (chain, key_pem) = client
		.obtain_certificate(&renewal.domains, renewal.responder.clone(), 10)
		.await?;

	// The certificate being replaced: its TLSA value is one this server served.
	let previous = may_block(|| fs::read_to_string(cert_path(data_dir)).ok());
	may_block(|| {
		install_issued(
			data_dir,
			&chain,
			&key_pem,
			&renewal.domains,
			renewal.reloadable.as_ref(),
			now_secs(),
		)
	})?;
	tracing::info!(domains = ?renewal.domains, "ACME certificate issued and installed");

	// Refresh the DANE TLSA record for the new certificate. A DNS failure must
	// not fail an otherwise-successful issuance, and it is not dropped either:
	// the publication is kept and the renewal loop retries it.
	if let Some((provider, hostname)) = &renewal.tlsa {
		let target = crate::dns::tlsa::Target {
			provider: Some(provider.as_ref()),
			hostname,
			data_dir,
		};
		let outcome =
			crate::dns::tlsa::refresh(&target, &chain, previous.as_deref(), now_secs()).await;
		crate::dns::tlsa::log_outcome(&outcome, hostname);
	}
	Ok(())
}

/// The production [`Issuer`]: one ACME order, then install the result.
impl Issuer for RenewalJob {
	fn issue(&self) -> Pin<Box<dyn Future<Output = Result<(), AcmeError>> + Send + '_>> {
		Box::pin(issue(self))
	}
}

/// Publish again a TLSA record whose last attempt failed, once its wait is
/// over, for the certificate in service.
async fn retry_tlsa(renewal: &RenewalJob) {
	let Some((provider, hostname)) = &renewal.tlsa else {
		return;
	};
	let target = crate::dns::tlsa::Target {
		provider: Some(provider.as_ref()),
		hostname,
		data_dir: &renewal.data_dir,
	};
	// Only a pair that works together is in service; anything else on disk
	// is not published.
	let (cert, key) = (cert_path(&renewal.data_dir), key_path(&renewal.data_dir));
	let in_service =
		may_block(|| crate::tls::usable_pair(&cert, &key).then(|| fs::read_to_string(&cert).ok()));
	let Some(Some(chain)) = in_service else {
		return;
	};
	if let Some(outcome) = crate::dns::tlsa::retry_due(&target, &chain, now_secs()).await {
		crate::dns::tlsa::log_outcome(&outcome, hostname);
	}
}

/// Renewal loop: wakes every minute and either serves an operator's request or
/// issues when the certificate is inside its renewal window. Errors are logged
/// and retried after a back-off; a CA outage never crashes serving.
///
/// Challenges an earlier run left published are withdrawn before the first
/// order. Once `stop` is requested the order in flight is dropped and every
/// challenge still published is withdrawn before the loop returns.
pub async fn run(renewal: RenewalJob, mut stop: StopSignal) {
	let responder = renewal.responder.clone();
	let renewing = async {
		responder.withdraw_pending().await;
		let mut backoff = Backoff::default();
		loop {
			// The provider is built once per pass, so a credential that
			// changed is picked up without a restart.
			if let Some(dns) = &renewal.dns {
				dns.refresh_or_keep("ACME renewal");
			}
			retry_tlsa(&renewal).await;
			if let Outcome::Failed(error) = cycle(
				&renewal,
				&renewal.data_dir,
				renewal.renew_before_days,
				now_secs(),
				&mut backoff,
			)
			.await
			{
				tracing::warn!(%error, "ACME renewal failed; will retry");
			}
			tokio::time::sleep(CHECK_INTERVAL).await;
		}
	};
	tokio::select! {
		_ = renewing => {}
		() = stop.requested() => {}
	}
	// The order in flight went with the loop above. What it had published
	// is withdrawn here, where `serve` waits for it, rather than on the
	// detached task its guard spawns, which a stopping runtime never runs.
	responder.withdraw_pending().await;
}

#[cfg(test)]
mod tests;

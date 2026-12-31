//! Minimal SMTP client for outbound delivery.
//!
//! Speaks just enough ESMTP to hand a message to a remote server: EHLO,
//! opportunistic STARTTLS (or TLS from the first byte), MAIL, RCPT, DATA.
//! Strict about replies; any unexpected code aborts the attempt.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
	HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::config::OutboundTls;
use crate::dane::policy::DaneOutcome;
use crate::dane::rrset::TlsaRrset;
use crate::dane::verify::verify_chain;

use super::local_failure::LocalFailure;
use super::timeouts::Phase;
use super::tls_outcome::{
	STARTTLS_NOT_SUPPORTED, TLSA_INVALID, TlsOutcome, VALIDATION_FAILURE, classify_handshake,
};

mod conn;
mod step;
pub(crate) use step::replied;
pub use step::{Step, reply_of};

/// The length of the complete reply at the start of `buffer`, for the fuzz
/// target of the outbound client (see `crate::fuzzing`).
#[doc(hidden)]
pub fn complete_reply_for_fuzzing(buffer: &[u8]) -> Option<usize> {
	conn::complete_reply(buffer)
}
#[cfg(test)]
use conn::complete_reply;
use conn::{Conn, Stream};

/// Whether the attempt may be retried later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
	/// 4xx or connection trouble: retry later.
	Transient(String),
	/// 5xx: the remote refused permanently.
	Permanent(String),
}

/// How the reason of a failed TLS handshake starts, for [`tls_connect`] (the
/// probe of a smarthost shows it as it is).
const HANDSHAKE_FAILED: &str = "TLS handshake failed";

/// Longest reason kept from a remote reply, in characters: the bound the
/// envelope's own last error already has.
const REASON_MAX: usize = 512;

impl DeliveryError {
	/// The error for a reply that was not the one expected. `raw` is the
	/// whole reply as received; the reason keeps it as one line. Whether it
	/// is worth retrying follows the reply's enhanced status when it has one
	/// (a 552 5.2.2 full mailbox is retried), else its basic code.
	fn from_reply(code: u16, raw: &str) -> Self {
		let reason = super::reply::normalize(code, raw);
		let text = reason.get(4..).unwrap_or_default();
		let permanent = code >= 500 && super::reply::classify(code, text).permanent;
		// The reply can run to 64 KiB, and the reason is stored for every
		// recipient it covers, rewritten on every attempt and sent in the
		// webhook events.
		let reason: String = reason.chars().take(REASON_MAX).collect();
		if permanent {
			DeliveryError::Permanent(reason)
		} else {
			DeliveryError::Transient(reason)
		}
	}
}

/// One outbound delivery attempt over an established stream.
///
/// `server_name` is the MX hostname used for TLS verification when the remote
/// offers STARTTLS. `tlsa` is the classified TLSA RRset of this MX: any secure
/// RRset, usable or not, makes STARTTLS mandatory (RFC 7672 section 2.2), and
/// usable records authenticate the presented certificate. Without TLSA and
/// without a mandate, TLS is opportunistic: a remote without STARTTLS still
/// gets the mail. Fail closed: a TLSA mismatch, or mandatory STARTTLS the
/// remote does not offer, returns a transient error so the message is
/// retried, never sent in the clear.
///
/// How the STARTTLS certificate is authenticated:
/// * usable TLSA records: accept-any handshake, then `verify_chain`
///   authenticates the chain against them (DANE-EE certificates are commonly
///   self-signed, so PKIX must not run first). This holds under MTA-STS
///   enforce and REQUIRETLS too.
/// * otherwise `require_tls` (MTA-STS enforce / REQUIRETLS): strict PKIX
///   (webpki + hostname).
/// * otherwise `mode` decides: [`OutboundTls::Strict`] (the default) uses
///   strict PKIX, [`OutboundTls::Opportunistic`] completes the handshake with
///   any certificate (encryption without authentication, the SMTP norm).
///
/// `tls` receives how the TLS part ended (for TLS-RPT), once the attempt gets
/// as far as the STARTTLS decision; it stays `None` before that.
///
/// This is the all-or-nothing form: any recipient the remote refuses fails
/// the call. The queue uses [`deliver_each`], which keeps one answer per
/// recipient.
#[allow(clippy::too_many_arguments)]
pub async fn deliver<S>(
	stream: S,
	server_name: &str,
	ehlo_hostname: &str,
	reverse_path: &str,
	recipients: &[String],
	data: &[u8],
	require_tls: bool,
	auth: Option<(&str, &str)>,
	tlsa: &TlsaRrset,
	mode: OutboundTls,
	tls: &mut Option<TlsOutcome>,
) -> Result<(), DeliveryError>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	let mut trace = Trace::default();
	let results = deliver_each(
		stream,
		server_name,
		ehlo_hostname,
		reverse_path,
		recipients,
		data,
		require_tls,
		false,
		auth,
		tlsa,
		mode,
		&mut trace,
	)
	.await;
	*tls = trace.tls;
	let results = results?;
	match results.into_iter().find_map(|(_, result)| result.err()) {
		Some(error) => Err(error),
		None => Ok(()),
	}
}

/// What a conversation showed besides the answer for each recipient.
#[derive(Debug, Default)]
pub struct Trace {
	/// How the TLS part ended (for TLS-RPT), once the conversation got as
	/// far as the STARTTLS decision.
	pub tls: Option<TlsOutcome>,
	/// Whether the session was set up and the mail transaction begun (MAIL
	/// was sent). A failure before that is about this exchanger, not the
	/// message, and the next exchanger may do better (RFC 5321 section 5.1).
	pub transaction: bool,
	/// The step before `MAIL FROM` the conversation was at; `None` once the
	/// session is set up, and while nothing of the server is in play.
	pub step: Option<Step>,
	/// Set once the session is ready for the transaction: greeted, inside
	/// TLS where that applies and past `AUTH` when there is one. Shared so
	/// the caller can see it when the attempt is cut off.
	pub ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
	/// The recipients the remote refused for themselves: each one whose
	/// `RCPT TO` got a refusal, and the lone recipient the reply to the final
	/// dot was about, when it was the only one accepted. Only such an answer
	/// is about the address; a reply to the greeting, EHLO, STARTTLS or
	/// `MAIL FROM` is about the sender or the session.
	pub answered: Vec<String>,
	/// Set as soon as the whole message, final dot included, is written:
	/// from then on the remote may have accepted it, and giving up on its
	/// reply would send it again on the next attempt (RFC 5321 section
	/// 4.5.3.2.6). Shared so the caller can see it while the reply is
	/// awaited.
	pub sent: std::sync::Arc<std::sync::atomic::AtomicBool>,
	/// What the session was: the reply that accepted the message, the TLS
	/// version and cipher, whether DANE authenticated the server.
	pub facts: SessionFacts,
	/// Given by the caller: the server speaks TLS from the first byte
	/// (RFC 8314), so the handshake comes before the greeting, its
	/// certificate must pass PKIX, and STARTTLS is not used.
	pub implicit_tls: bool,
}

/// What a delivery session showed about how the message was handed over,
/// for the evidence of a delivered recipient.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionFacts {
	/// The reply to the final dot, when the remote accepted the message.
	pub reply: Option<String>,
	/// The TLS protocol version and cipher suite, when the session was
	/// encrypted.
	pub tls: Option<(String, String)>,
	/// Whether DANE (TLSA records) authenticated the server.
	pub dane: bool,
	/// The MTA-STS mode of the recipient domain, when it published one.
	pub mta_sts: Option<String>,
}

/// The remote's answer for one recipient of a conversation.
pub type RecipientResult = (String, Result<(), DeliveryError>);

/// One outbound conversation with an answer per recipient (RFC 5321 §3.3).
///
/// Every recipient gets its own `RCPT TO`, and a refusal applies to that
/// recipient alone. DATA is sent when at least one recipient was accepted,
/// and its outcome applies to the accepted ones. `Err` means the
/// conversation broke before any recipient had an answer of its own (the
/// connection, the greeting, EHLO, STARTTLS, AUTH, `MAIL FROM`, or the
/// connection dropping mid-`RCPT`); it applies to every recipient. `trace`
/// receives the TLS outcome and how far the session got; the other
/// arguments are those of [`deliver`].
///
/// `reqtls` asks for REQUIRETLS (RFC 8689): TLS is mandatory and its
/// certificate is checked by PKIX unless usable TLSA records authenticate it,
/// as for `require_tls`; the server must offer
/// REQUIRETLS after STARTTLS, or the conversation fails before `MAIL FROM`
/// with a retryable `X.7.30`, and `MAIL FROM` then carries the parameter.
#[allow(clippy::too_many_arguments)]
pub async fn deliver_each<S>(
	stream: S,
	server_name: &str,
	ehlo_hostname: &str,
	reverse_path: &str,
	recipients: &[String],
	data: &[u8],
	require_tls: bool,
	reqtls: bool,
	auth: Option<(&str, &str)>,
	tlsa: &TlsaRrset,
	mode: OutboundTls,
	trace: &mut Trace,
) -> Result<Vec<RecipientResult>, DeliveryError>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	// Any secure TLSA RRset makes TLS mandatory, even when none of its
	// records can authenticate the server (RFC 7672 section 2.2).
	let tls_mandatory = require_tls || reqtls || *tlsa != TlsaRrset::Absent;
	let tlsa = tlsa.records();
	let implicit = trace.implicit_tls;
	let mut conn = if implicit {
		trace.step = Some(Step::Tls);
		// Always authenticated: no mode and no sender's wish accepts another
		// certificate, and a failure never falls back to clear text.
		let (stream, _) = tls_connect(Box::new(stream), server_name, true)
			.await
			.map_err(|failure| handshake_failed(failure, server_name, trace))?;
		record_session(&stream, trace);
		trace.tls = Some(TlsOutcome::Success);
		Conn::new(Box::new(stream))
	} else {
		Conn::new(Box::new(stream))
	};
	trace.step = Some(Step::Greeting);
	conn.expect(220, Phase::Greeting).await?;
	trace.step = None;
	// The envelope is checked before a single byte is written: the reverse
	// path and the recipients go into the `MAIL FROM` and `RCPT TO` command
	// lines, and a CR, an LF or a NUL in one of them would end that line
	// and open a command of the attacker's choosing. The check waits for
	// the greeting, so the remote sees a conversation that ends without a
	// command rather than a connection that never spoke.
	check_envelope(reverse_path, recipients)?;

	trace.step = Some(Step::Ehlo);
	conn.command(&format!("EHLO {ehlo_hostname}"), 250, Phase::Command)
		.await?;
	// Inside TLS already there is nothing to upgrade to.
	let offers_starttls = !implicit && conn.offers_keyword("STARTTLS");
	let mut offers_8bitmime = conn.last_reply().to_ascii_uppercase().contains("8BITMIME");
	if !implicit && !offers_starttls {
		trace.tls = Some(TlsOutcome::Failure(STARTTLS_NOT_SUPPORTED));
	}
	trace.step = Some(Step::StartTls);
	// DANE presence makes STARTTLS mandatory (RFC 7672 §2.2): never downgrade.
	if tls_mandatory && !implicit && !offers_starttls {
		return Err(LocalFailure::TlsRequired.transient(server_name, "no STARTTLS in EHLO"));
	}

	let mut tls_active = implicit;
	if offers_starttls {
		if let Err(error) = conn.command("STARTTLS", 220, Phase::Command).await {
			trace.tls = Some(TlsOutcome::Failure(STARTTLS_NOT_SUPPORTED));
			return Err(error);
		}
		let inner = conn.into_inner();
		// Authenticate the certificate via PKIX (webpki + hostname) unless usable
		// TLSA records do it (DANE, below), when TLS is mandated or strict mode
		// is set; a DANE-EE leaf is normally self-signed.
		let authenticate_pkix = pkix_required(require_tls || reqtls, !tlsa.is_empty(), mode);
		let (stream, peer_chain) = tls_connect(inner, server_name, authenticate_pkix)
			.await
			.map_err(|failure| handshake_failed(failure, server_name, trace))?;
		// DANE: authenticate the presented chain against validated TLSA records.
		// With none, this is a no-op (opportunistic); a mismatch fails closed.
		record_session(&stream, trace);
		match verify_chain(tlsa, &peer_chain, server_name) {
			DaneOutcome::Authenticated => trace.facts.dane = true,
			DaneOutcome::NoRecords => {}
			DaneOutcome::Mismatch => {
				trace.tls = Some(TlsOutcome::Failure(TLSA_INVALID));
				return Err(LocalFailure::TlsaMismatch.transient(server_name, "DANE mismatch"));
			}
		}
		trace.tls = Some(TlsOutcome::Success);
		conn = Conn::new(Box::new(stream));
		trace.step = Some(Step::Ehlo);
		conn.command(&format!("EHLO {ehlo_hostname}"), 250, Phase::Command)
			.await?;
		trace.step = Some(Step::StartTls);
		offers_8bitmime = conn.last_reply().to_ascii_uppercase().contains("8BITMIME");
		tls_active = true;
	}

	// What the message asks of the server is read here and judged after
	// `AUTH`, so that the session says whether a relay takes the credentials
	// whatever the message is. With `reqtls` TLS is mandatory, so the last
	// reply is the EHLO read inside it.
	let requiretls_missing = reqtls && !conn.offers_keyword("REQUIRETLS");

	// Relay (submission) AUTH: only over TLS, never in plaintext (fail closed).
	if let Some((username, password)) = auth {
		if !tls_active {
			return Err(DeliveryError::Permanent(
				"relay AUTH requested but smarthost offered no STARTTLS".into(),
			));
		}
		trace.step = Some(Step::Auth);
		step::authenticate(&mut conn, username, password).await?;
	}
	trace.step = None;
	trace.ready.store(true, std::sync::atomic::Ordering::SeqCst);

	// REQUIRETLS is offered only over an encrypted session (RFC 8689
	// section 4.2): a server that does not offer it gets no message.
	if requiretls_missing {
		return Err(
			LocalFailure::RequireTlsUnoffered.transient(server_name, "no REQUIRETLS in EHLO")
		);
	}

	let has_8bit = data.iter().any(|byte| byte & 0x80 != 0);
	if has_8bit && !offers_8bitmime {
		return Err(DeliveryError::Permanent(
			"remote does not support 8BITMIME for 8-bit message".into(),
		));
	}
	let mut mail_from = format!("MAIL FROM:<{reverse_path}>");
	if has_8bit {
		mail_from.push_str(" BODY=8BITMIME");
	}
	if reqtls {
		mail_from.push_str(" REQUIRETLS");
	}
	trace.transaction = true;
	conn.command(&mail_from, 250, Phase::Command).await?;
	let mut results = Vec::with_capacity(recipients.len());
	// Once the remote says the transaction has too many recipients, the
	// rest are not offered: they wait for a transaction of their own.
	let mut full: Option<DeliveryError> = None;
	for recipient in recipients {
		if let Some(error) = &full {
			results.push((recipient.clone(), Err(error.clone())));
			continue;
		}
		conn.send(&format!("RCPT TO:<{recipient}>"), Phase::Rcpt)
			.await?;
		// A reply refuses this recipient only; a broken connection (no
		// reply at all) is the `?` and leaves every recipient unanswered.
		let (code, text) = conn.reply(Phase::Rcpt).await?;
		let outcome = match code / 100 {
			2 => Ok(()),
			_ => {
				trace.answered.push(recipient.clone());
				Err(DeliveryError::from_reply(code, &text))
			}
		};
		if let Err(DeliveryError::Transient(reason)) = &outcome
			&& super::backoff::too_many_recipients(reason)
		{
			full = outcome.clone().err();
		}
		results.push((recipient.clone(), outcome));
	}
	if results.iter().any(|(_, outcome)| outcome.is_ok()) {
		let message_sent = std::sync::Arc::clone(&trace.sent);
		// The reply to the final dot is about a recipient only when it was the
		// only one accepted.
		let mut accepted = results.iter().filter(|(_, outcome)| outcome.is_ok());
		let lone = match (accepted.next(), accepted.next()) {
			(Some((recipient, _)), None) => Some(recipient.clone()),
			_ => None,
		};
		let mut at_end = false;
		let sent = async {
			conn.command("DATA", 354, Phase::DataInit).await?;
			conn.send_data(data).await?;
			message_sent.store(true, std::sync::atomic::Ordering::SeqCst);
			at_end = true;
			conn.expect(250, Phase::DataEnd).await
		}
		.await;
		match sent {
			Ok(()) => {
				let reply = super::reply::normalize(250, conn.last_reply());
				trace.facts.reply = Some(reply.chars().take(998).collect());
			}
			// No reply to the final dot within its limit (or a connection that
			// broke after it): whether the remote kept the message is unknowable,
			// and the recipients are retried. A possible second copy is the lesser
			// harm than a message lost (RFC 5321 section 4.5.3.2.6).
			Err(error) => {
				// A reply to the final dot is about the lone recipient. A broken
				// connection (no reply at all) is not.
				if at_end && !conn.is_broken() {
					trace.answered.extend(lone);
				}
				for (_, outcome) in results.iter_mut().filter(|(_, outcome)| outcome.is_ok()) {
					*outcome = Err(error.clone());
				}
			}
		}
	}
	// After a timeout or a failed read or write, the session is in no state
	// for QUIT: just close it.
	if !conn.is_broken() {
		let _ = conn.command("QUIT", 221, Phase::Quit).await;
	}
	Ok(results)
}

/// Check the envelope addresses before the conversation starts. The reverse
/// path and every recipient are written into a command line, so a value that
/// is not an address would put a line break, a NUL or a stray bracket on the
/// wire. The parser is the transport one (`Address::parse_transport`): an
/// unauthenticated sender's reverse path is accepted with it, and a bounce
/// sends to that address, so an address that reached the spool is one this
/// accepts. An empty reverse path is the null sender of a bounce and stays
/// allowed.
fn check_envelope(reverse_path: &str, recipients: &[String]) -> Result<(), DeliveryError> {
	if !reverse_path.is_empty() {
		check_address(reverse_path, "reverse path")?;
	}
	for recipient in recipients {
		check_address(recipient, "recipient")?;
	}
	Ok(())
}

/// Refuse an address that is not one, naming the rule it breaks instead of
/// repeating the value: it may hold the characters the refusal is about.
fn check_address(raw: &str, role: &str) -> Result<(), DeliveryError> {
	crate::util::address_reason::parse_transport(raw)
		.map(|_| ())
		.map_err(|why| DeliveryError::Permanent(format!("invalid {role}: {why}")))
}

/// Keep how a failed handshake ended (for TLS-RPT) and give the error of the
/// attempt. The text of the handshake error is for the log; the report to the
/// sender says the fixed sentence.
fn handshake_failed(
	(error, result_type): (DeliveryError, &'static str),
	server_name: &str,
	trace: &mut Trace,
) -> DeliveryError {
	trace.tls = Some(TlsOutcome::Failure(result_type));
	match error {
		DeliveryError::Transient(detail) if detail.starts_with(HANDSHAKE_FAILED) => {
			LocalFailure::Handshake.transient(server_name, &detail)
		}
		error => error,
	}
}

/// Note the TLS version and cipher suite of the session, for the evidence of
/// a delivered recipient.
fn record_session(stream: &tokio_rustls::client::TlsStream<Box<dyn Stream>>, trace: &mut Trace) {
	let (_, connection) = stream.get_ref();
	let version = connection
		.protocol_version()
		.map(|version| format!("{version:?}"));
	let cipher = connection
		.negotiated_cipher_suite()
		.map(|suite| format!("{:?}", suite.suite()));
	trace.facts.tls = version.zip(cipher);
}

/// Whether the STARTTLS certificate must pass PKIX (webpki roots and the
/// MX name). Usable TLSA records authenticate the server instead: DANE
/// takes precedence over MTA-STS (RFC 8461 section 2) and satisfies
/// REQUIRETLS (RFC 8689 section 4.2.1), and a DANE-EE certificate is
/// usually self-signed, so PKIX must not run in front of it. Without
/// them, a mandate (MTA-STS enforce, REQUIRETLS) or strict mode requires
/// PKIX.
fn pkix_required(require_tls: bool, dane_records: bool, mode: OutboundTls) -> bool {
	!dane_records && (require_tls || mode == OutboundTls::Strict)
}

/// Complete a TLS handshake (after STARTTLS, or from the first byte),
/// returning the encrypted stream and the DER certificate chain the peer
/// presented (leaf first), for DANE authentication.
///
/// With `authenticate` set, the certificate is strictly verified against the
/// webpki roots and must match `server_name` (PKIX). Otherwise the handshake
/// accepts any certificate (encryption only): the caller authenticates the
/// returned chain by another means (DANE via `verify_chain`) or accepts
/// unauthenticated TLS (opportunistic mode). The peer chain is captured in both
/// cases so DANE can run on it. A failure carries its RFC 8460 result type.
async fn tls_connect(
	stream: Box<dyn Stream>,
	server_name: &str,
	authenticate: bool,
) -> Result<
	(
		tokio_rustls::client::TlsStream<Box<dyn Stream>>,
		Vec<Vec<u8>>,
	),
	(DeliveryError, &'static str),
> {
	crate::tls::ensure_crypto_provider();
	let config = if authenticate {
		let mut roots = RootCertStore::empty();
		roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
		#[cfg(test)]
		TEST_ROOTS.with(|extra| {
			for root in extra.borrow().iter() {
				let _ = roots.add(root.clone());
			}
		});
		ClientConfig::builder()
			.with_root_certificates(roots)
			.with_no_client_auth()
	} else {
		ClientConfig::builder()
			.dangerous()
			.with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert::new()))
			.with_no_client_auth()
	};
	let name = ServerName::try_from(server_name.to_string()).map_err(|_| {
		(
			DeliveryError::Transient(format!("invalid TLS name {server_name}")),
			"validation-failure",
		)
	})?;
	let handshake = TlsConnector::from(Arc::new(config)).connect(name, stream);
	let tls = match tokio::time::timeout(Phase::TlsHandshake.limit(), handshake).await {
		Ok(Ok(tls)) => tls,
		Ok(Err(error)) => {
			return Err((
				DeliveryError::Transient(format!("{HANDSHAKE_FAILED}: {error}")),
				classify_handshake(&error),
			));
		}
		Err(_) => return Err((Phase::TlsHandshake.timed_out(), VALIDATION_FAILURE)),
	};
	let peer_chain = tls
		.get_ref()
		.1
		.peer_certificates()
		.map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
		.unwrap_or_default();
	Ok((tls, peer_chain))
}

#[cfg(test)]
thread_local! {
	/// Trust anchors added to the webpki roots for PKIX in tests on this
	/// thread: no test certificate chains to a public root.
	pub(crate) static TEST_ROOTS: std::cell::RefCell<Vec<CertificateDer<'static>>> =
		const { std::cell::RefCell::new(Vec::new()) };
}

/// A `rustls` certificate verifier that accepts ANY server certificate without
/// PKIX validation, used only when authentication is intentionally not done via
/// PKIX: opportunistic mode (encryption without authentication) or DANE (the
/// chain is authenticated afterwards against TLSA records). It is NEVER used when
/// TLS is mandated (`require_tls`).
///
/// The handshake signatures are still verified — against the presented
/// certificate's own key, using the process crypto provider's algorithms — so
/// the peer must hold the private key for the certificate it offers; only the
/// trust-anchor/hostname checks are skipped. `supported_verify_schemes` is taken
/// verbatim from the provider so the offered schemes match what we can verify.
#[derive(Debug)]
struct AcceptAnyServerCert {
	provider: Arc<tokio_rustls::rustls::crypto::CryptoProvider>,
}

impl AcceptAnyServerCert {
	fn new() -> Self {
		let provider = tokio_rustls::rustls::crypto::CryptoProvider::get_default()
			.cloned()
			.unwrap_or_else(|| Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()));
		AcceptAnyServerCert { provider }
	}
}

impl ServerCertVerifier for AcceptAnyServerCert {
	fn verify_server_cert(
		&self,
		_end_entity: &CertificateDer<'_>,
		_intermediates: &[CertificateDer<'_>],
		_server_name: &ServerName<'_>,
		_ocsp_response: &[u8],
		_now: UnixTime,
	) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
		Ok(ServerCertVerified::assertion())
	}

	fn verify_tls12_signature(
		&self,
		message: &[u8],
		cert: &CertificateDer<'_>,
		dss: &DigitallySignedStruct,
	) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
		tokio_rustls::rustls::crypto::verify_tls12_signature(
			message,
			cert,
			dss,
			&self.provider.signature_verification_algorithms,
		)
	}

	fn verify_tls13_signature(
		&self,
		message: &[u8],
		cert: &CertificateDer<'_>,
		dss: &DigitallySignedStruct,
	) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
		tokio_rustls::rustls::crypto::verify_tls13_signature(
			message,
			cert,
			dss,
			&self.provider.signature_verification_algorithms,
		)
	}

	fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
		self.provider
			.signature_verification_algorithms
			.supported_schemes()
	}
}

#[cfg(test)]
mod tests;

mod probe;
pub use probe::{probe, probe_implicit};

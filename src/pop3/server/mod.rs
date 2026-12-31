//! POP3 network server: TLS-only (implicit TLS on port 995).
//!
//! POP3 carries the password in USER/PASS, so this server never accepts
//! plaintext connections — there is no cleartext port 110 listener. This file
//! is the socket glue around the unit-tested `session` state machine and is
//! excluded from the no-network coverage gate.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[allow(unused_imports)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::directory_store::DirectoryHandle;
use crate::net::conn_limit::{Admission, Refusal, refuse};
use crate::net::deadline::{DEFAULT_PREAUTH_TIMEOUT, SessionClock};
use crate::net::response_writer;
use crate::smtp::line::LineDecoder;

use super::backend::MailboxBackend;
use super::session::{Backend, Response, Session};

const READ_BUFFER: usize = 4096;
/// Idle timeout per RFC 1939's recommended minimum (10 minutes).
pub(crate) const TIMEOUT: Duration = Duration::from_secs(600);

/// How often a session waiting for its next line asks again whether its
/// account is still the one that signed in.
const CREDENTIAL_TICK: Duration = Duration::from_secs(30);
/// Consecutive `-ERR` responses before the connection is dropped (abuse guard).
pub(crate) const MAX_ERROR_STREAK: u32 = 20;
/// Consecutive `[SYS/PERM]` replies (a message that cannot be read) before
/// the connection is dropped. Each may cost a read of a whole message, so
/// the count is separate from the client's own errors and much higher.
pub(crate) const MAX_UNAVAILABLE_STREAK: u32 = 200;
/// Default max concurrent connections for a POP3 listener.
const MAX_CONNECTIONS: usize = 500;

/// What a connection over a cap is told before it is closed.
fn refusal(why: Refusal) -> &'static [u8] {
	match why {
		Refusal::ListenerFull => b"-ERR [SYS/TEMP] too many connections, try again later\r\n",
		Refusal::ClientFull => b"-ERR [SYS/TEMP] too many connections from your address\r\n",
	}
}

/// A TLS-only POP3 server bound to one listener.
pub struct Server {
	data_dir: PathBuf,
	directory: DirectoryHandle,
	tls: TlsAcceptor,
	max_connections: usize,
	max_per_ip: usize,
	crypto: crate::storage::MessageCrypto,
	preauth_timeout: Duration,
	/// How often a waiting session asks whether its account still holds the
	/// credentials it signed in with.
	credential_tick: Duration,
	/// Shared per-account counter applied after authentication. `None`
	/// keeps the historical behaviour (no per-account cap).
	per_account_counter: Option<Arc<crate::net::per_account_conn::PerAccountCounter>>,
	/// Days a deleted message stays in the archive; `0` deletes it at once.
	retention_days: u64,
}

impl Server {
	/// Create a server. TLS is mandatory: POP3 credentials never cross
	/// plaintext.
	pub fn new(data_dir: PathBuf, directory: DirectoryHandle, tls: TlsAcceptor) -> Self {
		Self {
			data_dir,
			directory,
			tls,
			max_connections: MAX_CONNECTIONS,
			max_per_ip: crate::net::conn_limit::DEFAULT_MAILBOX_CONNECTIONS_PER_IP,
			crypto: crate::storage::MessageCrypto::disabled(),
			preauth_timeout: DEFAULT_PREAUTH_TIMEOUT,
			credential_tick: CREDENTIAL_TICK,
			per_account_counter: None,
			retention_days: 0,
		}
	}

	/// Apply the shared per-account counter after authentication.
	/// `None` keeps the listener free of any per-account cap (the
	/// historical behaviour).
	pub fn with_per_account_counter(
		mut self,
		counter: Arc<crate::net::per_account_conn::PerAccountCounter>,
	) -> Self {
		self.per_account_counter = Some(counter);
		self
	}

	/// Decode stored message bodies through `crypto` when serving RETR/TOP.
	pub fn with_crypto(mut self, crypto: crate::storage::MessageCrypto) -> Self {
		self.crypto = crypto;
		self
	}

	/// Cap concurrent connections for this listener (0 keeps the default).
	pub fn with_max_connections(mut self, max: usize) -> Self {
		if max > 0 {
			self.max_connections = max;
		}
		self
	}

	/// Cap the connections one client may hold on this listener (0 keeps the
	/// default). An IPv6 client is counted by its /64.
	pub fn with_max_connections_per_ip(mut self, max: usize) -> Self {
		if max > 0 {
			self.max_per_ip = max;
		}
		self
	}

	/// Set how often a waiting session asks whether its account still holds
	/// the credentials it signed in with (30 seconds by default).
	pub fn with_credential_tick(mut self, tick: Duration) -> Self {
		self.credential_tick = tick;
		self
	}

	/// Set the deadline for the whole phase before sign-in, counted from the
	/// start of the connection.
	pub fn with_preauth_timeout(mut self, timeout: Duration) -> Self {
		self.preauth_timeout = timeout;
		self
	}

	/// Archive a deleted message for this many days, as IMAP EXPUNGE does
	/// (`0` deletes it at once).
	pub fn with_retention_days(mut self, days: u64) -> Self {
		self.retention_days = days;
		self
	}

	/// Accept connections forever, one bounded task per connection.
	pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
		self.serve_on(listener).await
	}

	/// [`Self::serve`] over any source of connections.
	pub(crate) async fn serve_on<A: crate::net::accept::Accept>(
		self: Arc<Self>,
		listener: A,
	) -> std::io::Result<()> {
		let admission =
			Admission::new(self.max_connections, self.max_per_ip).with_loopback_reserve();
		let mut accepting = crate::net::accept::Accepting::new(listener);
		loop {
			let (stream, peer) = accepting.next().await;
			// A dual-stack `::` listener reports an IPv4 peer as
			// `::ffff:a.b.c.d`; canonicalize so the IP survives every
			// downstream consumer (auth, audit) as a plain `IpAddr::V4`.
			let peer = crate::net::canonical_peer(peer);
			let admitted = match admission.admit(peer.ip()) {
				Ok(admitted) => admitted,
				Err(why) => {
					tracing::warn!(%peer, ?why, "POP3 connection limit reached, refusing");
					refuse(stream, refusal(why));
					continue;
				}
			};
			let server = Arc::clone(&self);
			let peer_ip = peer.ip();
			tokio::spawn(async move {
				let _admitted = admitted;
				let _open = crate::metrics::open(crate::metrics::Protocol::Pop3);
				if let Err(error) = server.handle(stream, peer_ip).await {
					tracing::debug!(%error, "POP3 connection closed");
				}
			});
		}
	}

	async fn handle<S>(&self, stream: S, peer_ip: std::net::IpAddr) -> std::io::Result<()>
	where
		S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
	{
		let clock = SessionClock::start(self.preauth_timeout, TIMEOUT);
		let stream = crate::tls::accept_until(&self.tls, stream, clock.preauth_until()).await?;
		let backend = MailboxBackend::new_with_crypto(
			self.directory.clone(),
			self.data_dir.clone(),
			self.crypto.clone(),
		)
		.with_retention_days(self.retention_days);
		run(
			stream,
			backend,
			Some(peer_ip),
			clock,
			self.per_account_counter.clone(),
			self.credential_tick,
		)
		.await
	}
}

/// The protocol loop: greet, then read command lines and write responses until
/// the session ends or the peer disconnects.
async fn run<S, B: Backend>(
	mut stream: S,
	backend: B,
	peer_ip: Option<std::net::IpAddr>,
	mut clock: SessionClock,
	per_account_counter: Option<Arc<crate::net::per_account_conn::PerAccountCounter>>,
	credential_tick: Duration,
) -> std::io::Result<()>
where
	S: AsyncRead + AsyncWrite + Unpin,
{
	let mut session = Session::new(backend);
	session.set_peer_ip(peer_ip);
	if let Some(counter) = per_account_counter {
		session = session.with_per_account_counter(counter);
	}
	response_writer::write_response(&mut stream, &session.greeting().encode(), &clock, false)
		.await?;

	let mut decoder = LineDecoder::new();
	let mut buffer = [0u8; READ_BUFFER];
	// Consecutive error responses; too many means an abusive client.
	let mut error_streak = 0u32;
	let mut unavailable_streak = 0u32;
	loop {
		let line = match decoder.next_line() {
			Ok(Some(line)) => {
				clock.line_done();
				line
			}
			Ok(None) => {
				let deadline = clock.line(session.is_authenticated());
				let tick = (tokio::time::Instant::now() + credential_tick).min(deadline);
				let read = match tokio::time::timeout_at(tick, stream.read(&mut buffer)).await {
					Ok(Ok(n)) => n,
					Ok(Err(error)) => return Err(error),
					Err(_) if tokio::time::Instant::now() < deadline => {
						if session.account_withdrawn() {
							let reply =
								Response::Closing("account no longer available".to_string());
							response_writer::write_response(
								&mut stream,
								&reply.encode(),
								&clock,
								session.is_authenticated(),
							)
							.await?;
							return Ok(());
						}
						continue;
					}
					Err(_) => return Ok(()),
				};
				if read == 0 {
					return Ok(());
				}
				decoder.feed(&buffer[..read]);
				continue;
			}
			Err(_) => {
				let reply = Response::Err("line too long".to_string());
				response_writer::write_response(
					&mut stream,
					&reply.encode(),
					&clock,
					session.is_authenticated(),
				)
				.await?;
				return Ok(());
			}
		};

		let response = match String::from_utf8(line) {
			Ok(text) => session.handle_line(text.trim_end_matches(['\r', '\n'])),
			Err(_) => Response::Err("non-ASCII command".to_string()),
		};

		// Abuse guard: drop a client that only produces errors, and one
		// that keeps asking for messages that cannot be read. A `[SYS/...]`
		// reply that is not about a message neither counts nor resets.
		// The acceptance of a `USER` does not reset the streak either: it
		// is one half of a sign-in the password can still refuse, so a
		// client that alternates a valid `USER` with a failing `PASS`
		// still reaches the cap.
		if response.is_client_error() {
			error_streak += 1;
		} else if response.is_unavailable() {
			unavailable_streak += 1;
		} else if !matches!(response, Response::Err(_)) && !session.sign_in_pending() {
			error_streak = 0;
			unavailable_streak = 0;
		}
		if error_streak >= MAX_ERROR_STREAK || unavailable_streak >= MAX_UNAVAILABLE_STREAK {
			let reply = Response::Err("too many errors".to_string());
			let _ = response_writer::write_response(
				&mut stream,
				&reply.encode(),
				&clock,
				session.is_authenticated(),
			)
			.await;
			return Ok(());
		}

		let is_final = response.is_final();
		for piece in response.wire() {
			response_writer::write_response(
				&mut stream,
				&piece,
				&clock,
				session.is_authenticated(),
			)
			.await?;
		}
		if is_final {
			return Ok(());
		}
	}
}

#[cfg(test)]
mod tests;

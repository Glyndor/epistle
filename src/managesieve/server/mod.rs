//! ManageSieve network server (RFC 5804): plaintext on port 4190 with a
//! mandatory STARTTLS upgrade before authentication.
//!
//! This is the socket glue around the unit-tested `session` state machine and
//! `store`; it is excluded from the no-network coverage gate. Script content is
//! carried in non-synchronizing literals (`{n+}`), which is what real clients
//! (Thunderbird, Roundcube) send.

use crate::smtp::directory::SignedIn;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[allow(unused_imports)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::directory_store::DirectoryHandle;
use crate::net::conn_limit::{Admission, Refusal, refuse};
use crate::net::deadline::SessionClock;
use crate::net::response_writer;
use crate::smtp::line::LineDecoder;

use super::command;
use super::session::{Backend, Response, Session};
use super::store::ScriptStore;

const READ_BUFFER: usize = 4096;
/// Idle timeout before the connection is dropped (30 minutes).
pub(crate) const TIMEOUT: Duration = Duration::from_secs(1800);
/// Default maximum script literal size (1 MiB). Configurable per server
/// so the test suite can drive a small bound.
const DEFAULT_MAX_LITERAL: usize = super::store::MAX_SCRIPT_BYTES;
/// Default max concurrent connections for a ManageSieve listener.
const MAX_CONNECTIONS: usize = 100;

/// What a connection over a cap is told before it is closed.
fn refusal(why: Refusal) -> &'static [u8] {
	match why {
		Refusal::ListenerFull => b"BYE \"too many connections, try again later\"\r\n",
		Refusal::ClientFull => b"BYE \"too many connections from your address\"\r\n",
	}
}

/// Storage/auth backend backed by the live directory and the accounts tree.
struct DirectoryBackend {
	directory: DirectoryHandle,
	data_dir: PathBuf,
}

impl Backend for DirectoryBackend {
	fn verify(
		&self,
		authcid: &str,
		password: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> Option<String> {
		// Route through the directory's ban-aware path so the ban store
		// sees this attempt. ManageSieve only authenticates one protocol;
		// the per-account `allowed_protocols` set must opt in here for
		// an account to reach its scripts, and the wire response still
		// carries no oracle.
		self.directory.current().authenticate_with_ip(
			authcid,
			password,
			peer_ip,
			crate::config::Protocol::ManageSieve,
		)
	}
	fn verify_identity(
		&self,
		authcid: &str,
		password: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> Option<(String, Option<SignedIn>)> {
		let directory = self.directory.current();
		let (account, label) = directory.authenticate_with_ip_full(
			authcid,
			password,
			peer_ip,
			crate::config::Protocol::ManageSieve,
		)?;
		let signed_in = directory.signed_in_with(
			&account,
			crate::config::Protocol::ManageSieve,
			label.as_deref(),
		);
		Some((account, Some(signed_in)))
	}
	#[cfg(test)]
	fn held_id(&self, account: &str) -> Option<SignedIn> {
		Some(
			self.directory
				.current()
				.signed_in(account, crate::config::Protocol::ManageSieve),
		)
	}
	fn store(&self, account: &str) -> ScriptStore {
		ScriptStore::in_data_dir(&self.data_dir, account)
	}
	fn store_for(&self, account: &str, signed_in: Option<SignedIn>) -> ScriptStore {
		let directory = self.directory.clone();
		let name = account.to_string();
		self.store(account).only_while(move || {
			signed_in.is_some_and(|signed_in| directory.session_is_current(&name, signed_in))
		})
	}
	fn session_is_current(&self, account: &str, signed_in: Option<SignedIn>) -> bool {
		signed_in.is_some_and(|signed_in| self.directory.session_is_current(account, signed_in))
	}
}

/// A ManageSieve server bound to one listener.
pub struct Server {
	directory: DirectoryHandle,
	data_dir: PathBuf,
	tls: TlsAcceptor,
	max_connections: usize,
	max_per_ip: usize,
	max_literal: usize,
	preauth_timeout: Duration,
	/// How often a session waiting for a line asks whether its account still
	/// holds the credentials it signed in with.
	credential_tick: Duration,
}

impl Server {
	/// Create a server rooted at `data_dir`.
	pub fn new(data_dir: PathBuf, directory: DirectoryHandle, tls: TlsAcceptor) -> Self {
		Self {
			directory,
			data_dir,
			tls,
			max_connections: MAX_CONNECTIONS,
			max_per_ip: crate::net::conn_limit::DEFAULT_MANAGESIEVE_CONNECTIONS_PER_IP,
			max_literal: DEFAULT_MAX_LITERAL,
			preauth_timeout: crate::net::deadline::DEFAULT_PREAUTH_TIMEOUT,
			credential_tick: wire::CREDENTIAL_TICK,
		}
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

	/// Set the maximum script literal size accepted by this server.
	/// `0` keeps the default of 1 MiB; tests use a small bound so they
	/// can drive a "too large" rejection without sending megabytes.
	pub fn with_max_literal(mut self, max: usize) -> Self {
		if max > 0 {
			self.max_literal = max;
		}
		self
	}

	/// Set how often a session waiting for a line asks whether its account
	/// still holds the credentials it signed in with (30 seconds by default).
	pub fn with_credential_tick(mut self, tick: Duration) -> Self {
		self.credential_tick = tick;
		self
	}

	/// Set the pre-authentication read deadline. The default is 60
	/// seconds, short enough that an idle attacker cannot exhaust the
	/// listener's connection slots. Tests use a 2-second bound so a
	/// regression is caught in seconds, not minutes.
	pub fn with_preauth_timeout(mut self, timeout: Duration) -> Self {
		self.preauth_timeout = timeout;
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
			// `::ffff:a.b.c.d`; canonicalize so the audit channel and the
			// ban-aware authentication path see a plain `IpAddr::V4`.
			let peer = crate::net::canonical_peer(peer);
			let admitted = match admission.admit(peer.ip()) {
				Ok(admitted) => admitted,
				Err(why) => {
					tracing::warn!(%peer, ?why, "ManageSieve connection limit reached, refusing");
					refuse(stream, refusal(why));
					continue;
				}
			};
			let server = Arc::clone(&self);
			let peer_ip = peer.ip();
			tokio::spawn(async move {
				let _admitted = admitted;
				let _open = crate::metrics::open(crate::metrics::Protocol::ManageSieve);
				if let Err(error) = server.handle(stream, peer_ip).await {
					tracing::debug!(%error, "ManageSieve connection closed");
				}
			});
		}
	}

	async fn handle<S>(&self, stream: S, peer_ip: std::net::IpAddr) -> std::io::Result<()>
	where
		S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	{
		self.handle_inner(stream, peer_ip).await
	}

	/// Drive one connection from the command loop, given any bidirectional
	/// stream. Public so the test suite can drive it with an in-memory
	/// `tokio::io::duplex` pair without going through a real listener.
	pub async fn handle_stream<S>(&self, stream: S) -> std::io::Result<()>
	where
		S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	{
		self.handle_inner(
			stream,
			std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
		)
		.await
	}

	/// Test-only: drive the command loop with a pre-authenticated
	/// session for `account`. Avoids a STARTTLS handshake so the test
	/// can use an in-memory `tokio::io::duplex` pair directly.
	#[cfg(test)]
	pub async fn handle_preauth_for_test<S>(&self, stream: S, account: &str) -> std::io::Result<()>
	where
		S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	{
		let backend = DirectoryBackend {
			directory: self.directory.clone(),
			data_dir: self.data_dir.clone(),
		};
		let mut session = Session::new(backend, true);
		session.adopt_account_for_test(account);
		run_command_loop(
			stream,
			session,
			self.max_literal,
			SessionClock::start(self.preauth_timeout, TIMEOUT),
			self.preauth_timeout,
			self.credential_tick,
			None,
		)
		.await
	}

	/// Test-only: drive the command loop over a stream that is already TLS,
	/// with no account signed in, so the test can run `AUTHENTICATE` over it.
	#[cfg(test)]
	pub async fn handle_tls_stream_for_test<S>(&self, stream: S) -> std::io::Result<()>
	where
		S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	{
		let backend = DirectoryBackend {
			directory: self.directory.clone(),
			data_dir: self.data_dir.clone(),
		};
		let session = Session::new(backend, true);
		run_command_loop(
			stream,
			session,
			self.max_literal,
			SessionClock::start(self.preauth_timeout, TIMEOUT),
			self.preauth_timeout,
			self.credential_tick,
			None,
		)
		.await
	}

	async fn handle_inner<S>(&self, stream: S, peer_ip: std::net::IpAddr) -> std::io::Result<()>
	where
		S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	{
		let backend = DirectoryBackend {
			directory: self.directory.clone(),
			data_dir: self.data_dir.clone(),
		};
		let mut session = Session::new(backend, false);
		session.set_peer_ip(Some(peer_ip));
		run_command_loop(
			stream,
			session,
			self.max_literal,
			SessionClock::start(self.preauth_timeout, TIMEOUT),
			self.preauth_timeout,
			self.credential_tick,
			Some(&self.tls),
		)
		.await
	}
}

/// Drive the command loop with the given pre-built session. Both the
/// real connection path and the test-only pre-authenticated path share
/// this body so the literal-framing rules cannot diverge.
async fn run_command_loop<S, B>(
	stream: S,
	mut session: Session<B>,
	max_literal: usize,
	mut clock: SessionClock,
	preauth_timeout: Duration,
	credential_tick: Duration,
	tls_acceptor: Option<&tokio_rustls::TlsAcceptor>,
) -> std::io::Result<()>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	B: Backend,
{
	let mut stream: Box<dyn Connection> = Box::new(stream);
	let greeting = session.greeting();
	write_response(&mut stream, &greeting, &clock, session.account_is_some()).await?;

	let mut decoder = LineDecoder::new();
	let mut buffer = [0u8; READ_BUFFER];
	// Before authentication the whole phase shares one deadline counted
	// from the start of the session, so neither a slow trickle of bytes
	// nor a stream of cheap commands can hold the connection past it.
	// The bound covers every write and flush the server tries to put
	// on the wire too, otherwise a peer that stops reading would keep
	// the listener slot alive. After signing in each command gets the
	// idle timeout for its line, and a fresh one for its literal from
	// the moment the line is complete. A session that signs out
	// (UNAUTHENTICATE) starts a new pre-authentication phase, with a
	// new window.
	let mut was_signed_in = session.account_is_some();
	loop {
		let signed_in = session.account_is_some();
		if was_signed_in && !signed_in {
			clock.restart_preauth_from_now(preauth_timeout);
		}
		was_signed_in = signed_in;
		let line_deadline = clock.step(signed_in);
		let Some(line) = read_line(
			&mut stream,
			&mut decoder,
			&mut buffer,
			line_deadline,
			credential_tick,
			|| session.account_withdrawn(),
		)
		.await?
		else {
			let reply = if session.account_withdrawn() {
				Response::Bye("account no longer available".into())
			} else {
				Response::Bye("Pre-authentication timeout.".into())
			};
			write_response(&mut stream, &reply, &clock, session.account_is_some()).await?;
			return Ok(());
		};
		let read_deadline = clock.step(session.account_is_some());
		let Ok(line) = String::from_utf8(line) else {
			write_response(
				&mut stream,
				&Response::No(Some("Non-UTF-8 command.".into())),
				&clock,
				session.account_is_some(),
			)
			.await?;
			continue;
		};
		if line.trim().is_empty() {
			continue;
		}

		// PUTSCRIPT/CHECKSCRIPT carry a trailing literal with the script.
		let literal = match command::trailing_literal(&line) {
			Some(literal) if literal.len > max_literal => {
				write_response(
					&mut stream,
					&Response::Bye("literal too large".into()),
					&clock,
					session.account_is_some(),
				)
				.await?;
				return Ok(());
			}
			Some(literal) => {
				// Reject commands whose failure is known before the script arrives.
				// Only a non-synchronizing literal has bytes to discard on rejection.
				// A SASL response sent as a literal is not a command: the session
				// reads it as the answer to its challenge.
				let rejection = match command::parse(&line, None) {
					_ if session.awaits_sasl_response() => None,
					Err(command::ParseError::MissingLiteral) if !session.account_is_some() => {
						Some("Authenticate first.")
					}
					Err(command::ParseError::MissingLiteral) => None,
					Err(_) => Some("Bad command."),
					Ok(_) => None,
				};
				if let Some(message) = rejection {
					write_response(
						&mut stream,
						&Response::No(Some(message.into())),
						&clock,
						session.account_is_some(),
					)
					.await?;
					if !literal.synchronizing {
						match discard::literal(
							&mut *stream,
							&mut decoder,
							literal.len,
							read_deadline,
						)
						.await
						{
							Ok(drained) if drained.complete => {}
							Ok(_) => return Ok(()),
							Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
								write_response(
									&mut stream,
									&Response::Bye("read timeout".into()),
									&clock,
									session.account_is_some(),
								)
								.await?;
								return Ok(());
							}
							Err(error) => return Err(error),
						}
					}
					continue;
				}
				let read = read_literal(
					&mut stream,
					&mut decoder,
					&mut buffer,
					literal.len,
					read_deadline,
				)
				.await;
				match read {
					Ok(Some(bytes)) => Some(bytes),
					Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
						write_response(
							&mut stream,
							&Response::Bye("read timeout".into()),
							&clock,
							session.account_is_some(),
						)
						.await?;
						return Ok(());
					}
					Err(error) => return Err(error),
					Ok(None) => {
						// The connection closed before the announced
						// literal size arrived: drop the partial payload
						// instead of parsing it as a complete script.
						write_response(
							&mut stream,
							&Response::No(Some("Literal truncated by connection close.".into())),
							&clock,
							session.account_is_some(),
						)
						.await?;
						continue;
					}
				}
			}
			None => None,
		};

		// Commands read and write files and wait for the script lock.
		let response = crate::util::blocking::may_block(|| session.handle_line(&line, literal));
		// UNAUTHENTICATE clears the account inside `handle_line`. The
		// loop-top check catches it on the next iteration, but only after
		// the OK response has already gone out under the previous (and
		// possibly expired) preauth deadline. Open a fresh window here,
		// before the write, so a peer that stops reading cannot use the
		// old clock to close a session that has just signed out.
		let signed_in = session.account_is_some();
		if was_signed_in && !signed_in {
			clock.restart_preauth_from_now(preauth_timeout);
			was_signed_in = signed_in;
		}
		let upgrade = response.starts_tls();
		let close = response.is_final();
		write_response(&mut stream, &response, &clock, session.account_is_some()).await?;
		if close {
			return Ok(());
		}
		if upgrade {
			let Some(tls) = tls_acceptor else {
				return Ok(());
			};
			let upgraded = crate::tls::accept_until(tls, stream, read_deadline).await?;
			stream = Box::new(upgraded);
			session.set_tls();
			decoder = LineDecoder::new();
			let greeting = session.greeting();
			write_response(&mut stream, &greeting, &clock, session.account_is_some()).await?;
		}
	}
}

/// A boxable bidirectional stream (plain or TLS).
trait Connection: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Connection for T {}

#[cfg(test)]
mod tests;

mod discard;

mod wire;
use wire::{read_line, read_literal, write_response};

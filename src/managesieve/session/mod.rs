//! Sans-IO ManageSieve session state machine (RFC 5804).
//!
//! The session owns no socket: it consumes parsed [`Command`]s and returns a
//! [`Response`] the network layer encodes and writes. A [`Backend`] supplies
//! credential verification and the per-account script store, so the protocol is
//! fully unit-testable. SASL is refused on a cleartext link (fail closed).

use super::command::Command;
use super::store::{ScriptStore, StoreError};
use crate::smtp::directory::SignedIn;

/// The Sieve extensions advertised in the `SIEVE` capability: only those the
/// interpreter actually honors at delivery time. A client checks this list
/// before `require`-ing an extension, so it must match the interpreter.
pub const SIEVE_EXTENSIONS: &str = crate::sieve::EXTENSIONS;

/// Storage and authentication backing a session.
pub trait Backend {
	/// Verify SASL PLAIN credentials, returning the canonical account name.
	/// `peer_ip` is the client address the network layer recorded; the
	/// ban store keys its per-IP row on it.
	fn verify(
		&self,
		authcid: &str,
		password: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> Option<String>;
	/// Like [`Backend::verify`], also returning the identifier the account
	/// holds, read from the same directory that checked the credential. A
	/// backend with no directory keeps the default.
	fn verify_identity(
		&self,
		authcid: &str,
		password: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> Option<(String, Option<SignedIn>)> {
		self.verify(authcid, password, peer_ip)
			.map(|account| (account, None))
	}
	/// The identifier `account` holds, for the test-only sign-in that skips
	/// `AUTHENTICATE`.
	#[cfg(test)]
	fn held_id(&self, _account: &str) -> Option<SignedIn> {
		None
	}
	/// The script store for an authenticated account.
	fn store(&self, account: &str) -> ScriptStore;
	/// As [`Self::store`], for the session that signed in as `signed_in`: the
	/// store asks again, once it holds the account's scripts, whether that
	/// session is still current. A backend with no directory to ask keeps the
	/// default.
	fn store_for(&self, account: &str, _signed_in: Option<SignedIn>) -> ScriptStore {
		self.store(account)
	}
	/// Whether the signed-in `account` may still act: it is live and still
	/// holds the identifier it signed in with. Asked before every command
	/// once signed in. A backend with no directory to ask keeps the default.
	fn session_is_current(&self, _account: &str, _signed_in: Option<SignedIn>) -> bool {
		true
	}
}

/// What the session wants written back; [`Response::encode`] renders the bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Response {
	/// Empty SASL challenge, awaiting a client response.
	Continuation,
	/// `OK`, optionally with a human message.
	Ok(Option<String>),
	/// `NO`, optionally with a human message.
	No(Option<String>),
	/// `NO (CODE) "message"` — a coded failure (e.g. `QUOTA`).
	NoCode(&'static str, String),
	/// `BYE "message"` then close.
	Bye(String),
	/// Raw lines (already encoded) followed by a final `OK`.
	Lines {
		/// Pre-encoded lines to write first (each must include its own
		/// CRLF).
		lines: Vec<String>,
		/// Final `OK` response (without CRLF); appended after the lines.
		ok: String,
	},
	/// A script body returned as a literal, followed by `OK` (GETSCRIPT).
	Script(String),
	/// Send `OK` then upgrade the connection to TLS (STARTTLS).
	StartTls,
}

impl Response {
	/// Encode to the exact bytes sent on the wire.
	pub fn encode(&self) -> Vec<u8> {
		match self {
			Response::Continuation => b"\"\"\r\n".to_vec(),
			Response::Ok(msg) => line("OK", msg.as_deref()),
			Response::No(msg) => line("NO", msg.as_deref()),
			Response::NoCode(code, msg) => format!("NO ({code}) {}\r\n", quoted(msg)).into_bytes(),
			Response::Bye(msg) => format!("BYE {}\r\n", quoted(msg)).into_bytes(),
			Response::Lines { lines, ok } => {
				let mut out = String::new();
				for entry in lines {
					out.push_str(entry);
					out.push_str("\r\n");
				}
				out.push_str(&format!("OK {}\r\n", quoted(ok)));
				out.into_bytes()
			}
			Response::Script(content) => {
				let mut out = format!("{{{}}}\r\n", content.len()).into_bytes();
				out.extend_from_slice(content.as_bytes());
				out.extend_from_slice(b"\r\nOK\r\n");
				out
			}
			Response::StartTls => b"OK \"Begin TLS negotiation now.\"\r\n".to_vec(),
		}
	}

	/// Whether the connection should close after this response.
	pub fn is_final(&self) -> bool {
		matches!(self, Response::Bye(_))
	}

	/// Whether the network layer must upgrade to TLS after sending this.
	pub fn starts_tls(&self) -> bool {
		matches!(self, Response::StartTls)
	}
}

/// How many failed `AUTHENTICATE` attempts close the connection, matching the
/// SMTP and IMAP auth paths so this protocol is not a softer brute-force target.
pub(crate) const MAX_AUTH_FAILURES: u8 = 3;

/// One ManageSieve connection's protocol state.
pub struct Session<B: Backend> {
	backend: B,
	pending_plain: bool,
	tls: bool,
	account: Option<String>,
	/// The identifier the account held when it signed in.
	signed_in: Option<SignedIn>,
	/// Failed `AUTHENTICATE` attempts on this connection.
	auth_failures: u8,
	/// The client peer IP, set by the network layer before the command
	/// loop starts. Drives the per-IP ban store check on every
	/// `AUTHENTICATE` attempt.
	peer_ip: Option<std::net::IpAddr>,
}

impl<B: Backend> Session<B> {
	/// Start an unauthenticated session. `tls` is `true` once the transport is
	/// encrypted (set again by the network layer after STARTTLS).
	pub fn new(backend: B, tls: bool) -> Self {
		Self {
			backend,
			pending_plain: false,
			tls,
			account: None,
			signed_in: None,
			auth_failures: 0,
			peer_ip: None,
		}
	}

	/// Mark the transport as encrypted (called after a STARTTLS upgrade).
	pub fn set_tls(&mut self) {
		self.tls = true;
	}

	/// Adopt `account` as the authenticated account without going through
	/// `AUTHENTICATE`. The session must already be over TLS (`set_tls`).
	/// Test-only: lets the test suite exercise an authenticated session
	/// without a STARTTLS handshake.
	#[cfg(test)]
	pub fn adopt_account_for_test(&mut self, account: &str) {
		self.account = Some(account.to_string());
		self.signed_in = self.backend.held_id(account);
	}

	/// Whether the session has sent an empty SASL challenge and waits for the
	/// client's response, which may come as a literal.
	pub fn awaits_sasl_response(&self) -> bool {
		self.pending_plain
	}

	/// Set the client peer IP for ban-store enforcement. Called by the
	/// network layer after `accept()`; `None` for in-memory tests.
	pub fn set_peer_ip(&mut self, ip: Option<std::net::IpAddr>) {
		self.peer_ip = ip;
	}

	/// Whether an account has been adopted via `AUTHENTICATE` (or the
	/// test-only `adopt_account_for_test`). The command loop uses this
	/// to pick the right read deadline, short pre-auth, longer
	/// post-auth, and to tell the shared writer whether the response
	/// goes out under the stall window, so a slow client cannot exhaust
	/// the listener's connection slots.
	pub fn account_is_some(&self) -> bool {
		self.account.is_some()
	}

	/// The capability banner sent on connect and after STARTTLS.
	pub fn greeting(&self) -> Response {
		Response::Lines {
			lines: self.capabilities(),
			ok: "ManageSieve ready.".to_string(),
		}
	}

	/// Whether the account this session signed in as may no longer act. Asked
	/// by the connection loop while it waits for a line.
	pub fn account_withdrawn(&self) -> bool {
		match &self.account {
			Some(account) => !self.backend.session_is_current(account, self.signed_in),
			None => false,
		}
	}

	/// Consume a client line and its optional literal.
	/// A signed-in account that was disabled, reset, removed or replaced since
	/// it signed in gets
	/// `BYE` instead, and the connection ends.
	pub fn handle_line(&mut self, line: &str, literal: Option<Vec<u8>>) -> Response {
		if let Some(account) = &self.account
			&& !self.backend.session_is_current(account, self.signed_in)
		{
			return Response::Bye("account no longer available".to_string());
		}
		if std::mem::take(&mut self.pending_plain) {
			let response = literal
				.and_then(|bytes| String::from_utf8(bytes).ok())
				.or_else(|| {
					line.strip_prefix('"')?
						.strip_suffix('"')
						.map(str::to_string)
				});
			if line == "*" || response.as_deref() == Some("*") {
				return Response::No(Some("Authentication cancelled.".into()));
			}
			return self.authenticate("PLAIN", Some(response.unwrap_or_default()));
		}
		match super::command::parse(line, literal) {
			Ok(command) => self.handle(command),
			Err(_) => Response::No(Some("Bad command.".into())),
		}
	}

	/// Drive the session with one parsed command.
	pub fn handle(&mut self, command: Command) -> Response {
		match command {
			Command::Capability => Response::Lines {
				lines: self.capabilities(),
				ok: "Capabilities follow.".to_string(),
			},
			Command::Logout => Response::Bye("Goodbye.".to_string()),
			Command::Noop(tag) => Response::Ok(tag),
			Command::StartTls if self.tls => Response::No(Some("Already using TLS.".to_string())),
			Command::StartTls => Response::StartTls,
			Command::Authenticate { mechanism, initial } => self.authenticate(&mechanism, initial),
			Command::Unauthenticate if self.account.is_some() => {
				self.account = None;
				Response::Ok(None)
			}
			Command::Unauthenticate => Response::No(Some("Not authenticated.".to_string())),
			other => {
				let response = self.script_command(other);
				self.unless_withdrawn(response)
			}
		}
	}

	/// A store that refused because the session is no longer current ends the
	/// connection instead of asking the client to try later.
	fn unless_withdrawn(&self, response: Response) -> Response {
		if matches!(response, Response::NoCode("TRYLATER", _)) && self.account_withdrawn() {
			return Response::Bye("account no longer available".to_string());
		}
		response
	}

	/// Commands that require an authenticated session.
	fn script_command(&mut self, command: Command) -> Response {
		let Some(account) = self.account.clone() else {
			return Response::No(Some("Authenticate first.".to_string()));
		};
		let store = self.backend.store_for(&account, self.signed_in);
		match command {
			Command::ListScripts => match store.list() {
				Ok(scripts) => Response::Lines {
					lines: scripts
						.iter()
						.map(|s| {
							if s.active {
								format!("{} ACTIVE", quoted(&s.name))
							} else {
								quoted(&s.name)
							}
						})
						.collect(),
					ok: "Listed.".to_string(),
				},
				Err(error) => store_error(error),
			},
			Command::GetScript(name) => match store.get(&name) {
				Ok(content) => Response::Script(content),
				Err(error) => store_error(error),
			},
			Command::PutScript { name, content } => result(store.put(&name, &content)),
			Command::CheckScript { content } => result(ScriptStore::validate(&content)),
			Command::SetActive(name) => {
				let target = (!name.is_empty()).then_some(name);
				result(store.set_active(target.as_deref()))
			}
			Command::DeleteScript(name) => result(store.delete(&name)),
			Command::RenameScript { from, to } => result(store.rename(&from, &to)),
			Command::HaveSpace { name, size } => result(store.have_space(&name, size)),
			_ => Response::No(Some("Unsupported command.".to_string())),
		}
	}

	/// Handle `AUTHENTICATE`. Only SASL PLAIN over TLS is accepted.
	fn authenticate(&mut self, mechanism: &str, initial: Option<String>) -> Response {
		if self.account.is_some() {
			return Response::No(Some("Already authenticated.".to_string()));
		}
		if !self.tls {
			return Response::NoCode("ENCRYPT-NEEDED", "TLS is required first.".to_string());
		}
		if !mechanism.eq_ignore_ascii_case("PLAIN") {
			return Response::No(Some("Only SASL PLAIN is supported.".to_string()));
		}
		let Some(initial) = initial else {
			self.pending_plain = true;
			return Response::Continuation;
		};
		self.pending_plain = false;
		let account = crate::smtp::auth::parse_plain(&initial)
			.ok()
			.and_then(|creds| {
				self.backend
					.verify_identity(&creds.authcid, &creds.password, self.peer_ip)
			});
		match account {
			Some((account, id)) => {
				self.account = Some(account);
				self.signed_in = id;
				self.auth_failures = 0;
				Response::Ok(Some("Authenticated.".to_string()))
			}
			None => {
				self.auth_failures = self.auth_failures.saturating_add(1);
				if self.auth_failures >= MAX_AUTH_FAILURES {
					// Close the connection so an attacker cannot guess unbounded
					// credentials on a single connection (matches SMTP/IMAP).
					return Response::Bye("Too many authentication failures.".to_string());
				}
				Response::No(Some("Authentication failed.".to_string()))
			}
		}
	}

	/// The capability lines for the current transport state.
	fn capabilities(&self) -> Vec<String> {
		let mut lines = vec![
			format!("{} {}", quoted("IMPLEMENTATION"), quoted("epistle")),
			format!("{} {}", quoted("SIEVE"), quoted(SIEVE_EXTENSIONS)),
			format!("{} {}", quoted("VERSION"), quoted("1.0")),
		];
		if self.tls {
			lines.push(format!("{} {}", quoted("SASL"), quoted("PLAIN")));
		} else {
			lines.push(quoted("STARTTLS"));
		}
		lines
	}
}

/// Map a store result to an `OK`/`NO` response.
fn result(outcome: Result<(), StoreError>) -> Response {
	match outcome {
		Ok(()) => Response::Ok(None),
		Err(error) => store_error(error),
	}
}

/// Map a [`StoreError`] to the appropriate ManageSieve failure response.
fn store_error(error: StoreError) -> Response {
	match error {
		StoreError::InvalidName => Response::No(Some(format!(
			"Invalid script name: use 1 to {} characters and at most {} bytes, in Unicode normal form C, with no slash, backslash, control or bidirectional character, no space at either end, and not . or .., for example keep-spam.",
			super::store::MAX_NAME_CHARS,
			super::store::MAX_NAME_BYTES
		))),
		StoreError::NoSuchScript => Response::NoCode("NONEXISTENT", "No such script.".to_string()),
		StoreError::AlreadyExists => {
			Response::NoCode("ALREADYEXISTS", "Script already exists.".to_string())
		}
		StoreError::ActiveScript => {
			Response::NoCode("ACTIVE", "Cannot delete the active script.".to_string())
		}
		StoreError::InvalidScript(reason) => {
			Response::No(Some(format!("Script does not parse: {reason}")))
		}
		StoreError::TooLarge => {
			Response::NoCode("QUOTA/MAXSIZE", "Script is too large.".to_string())
		}
		StoreError::TooManyScripts => {
			Response::NoCode("QUOTA/MAXSCRIPTS", "Too many scripts.".to_string())
		}
		// Both can pass: the disk may recover and a changed store can be read
		// again, so the client is told to retry (RFC 5804 section 1.3).
		StoreError::Io | StoreError::StateMismatch => {
			Response::NoCode("TRYLATER", "Storage error.".to_string())
		}
	}
}

/// Render `OK`/`NO` with an optional quoted message.
fn line(status: &str, message: Option<&str>) -> Vec<u8> {
	match message {
		Some(message) => format!("{status} {}\r\n", quoted(message)).into_bytes(),
		None => format!("{status}\r\n").into_bytes(),
	}
}

/// A ManageSieve quoted string with `"` and `\` escaped.
fn quoted(value: &str) -> String {
	let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
	format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests;

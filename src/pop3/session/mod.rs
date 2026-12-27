//! Sans-IO POP3 session state machine (RFC 1939).
//!
//! The session owns no sockets: it consumes parsed [`Command`]s and returns a
//! [`Response`] the network layer encodes and writes. A [`Backend`] supplies
//! credential verification, the message index taken at login, message bytes
//! on demand, and deletion
//! at QUIT — all injectable, so the protocol is fully unit-testable.

use std::sync::Arc;

use super::bounds::{MAX_MESSAGE_OCTETS, MAX_SESSION_MESSAGES};
use super::command::Command;
use crate::smtp::directory::SignedIn;
use crate::smtp::directory::hash_gate::Verdict;

/// What a refused login answers (RFC 3206 `[AUTH]`): the same text whichever
/// of the user or the password was wrong, or whether the source is banned.
pub(crate) const AUTH_FAILED: &str = "[AUTH] authentication failed";

/// Storage backing a POP3 session. Implementations talk to the real mailbox;
/// tests supply an in-memory fake.
pub trait Backend {
	/// Verify credentials, returning the canonical account name on success.
	/// `peer_ip` is the client address the network layer recorded; passing
	/// `None` skips the ban-store check on the IP (the ban store already
	/// handles `unknown` as "not banned"). The audit log and the per-IP
	/// ban row are keyed on this address.
	fn verify(&self, user: &str, pass: &str, peer_ip: Option<std::net::IpAddr>) -> Option<String>;
	/// Like [`Backend::verify`], but tells a refusal from a sign-in the server
	/// had no room to check. A backend with no such limit keeps the default.
	fn verify_checked(&self, user: &str, pass: &str, peer_ip: Option<std::net::IpAddr>) -> Verdict {
		match self.verify(user, pass, peer_ip) {
			Some(account) => Verdict::Admitted {
				account,
				label: None,
			},
			None => Verdict::Refused,
		}
	}
	/// Like [`Backend::verify_checked`], also returning the identifier the
	/// admitted account holds, read from the same directory that checked the
	/// credential. A backend with no directory keeps the default.
	fn verify_identity(
		&self,
		user: &str,
		pass: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> (Verdict, Option<SignedIn>) {
		(self.verify_checked(user, pass, peer_ip), None)
	}
	/// The index of the account's inbox at login: `(unique-id, octets)` in
	/// arrival order, at most [`MAX_SESSION_MESSAGES`] entries (the newest
	/// when there are more). No message
	/// body is read.
	fn list(&self, account: &str) -> Vec<(String, usize)>;
	/// The bytes of one message of the index, read when a command needs it.
	/// `None` when it is gone, unreadable, or larger than
	/// [`MAX_MESSAGE_OCTETS`].
	fn fetch(&self, account: &str, uid: &str) -> Option<Vec<u8>>;
	/// Permanently remove the given unique-ids (committed at QUIT). An error
	/// means some of them are still there, and QUIT answers `-ERR`.
	fn remove(&self, account: &str, uids: &[String]) -> std::io::Result<()>;
	/// Whether the signed-in `account` may still act: it is live and still
	/// holds the identifier it signed in with. Asked before every command of
	/// the TRANSACTION state. A backend with no directory to ask keeps the
	/// default.
	fn session_is_current(&self, _account: &str, _signed_in: Option<SignedIn>) -> bool {
		true
	}
}

/// What the session wants written back. Encoding (dot-stuffing, CRLF, the
/// terminating line) is handled by [`Response::encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
	/// Empty SASL challenge, awaiting a client response.
	Continuation,
	/// `+OK <text>`
	Ok(String),
	/// `-ERR <text>`
	Err(String),
	/// `+OK <text>` followed by a dot-terminated body.
	Multiline {
		/// Status line text (after `+OK ` and before CRLF).
		status: String,
		/// Raw body bytes. The encoder dot-stuffs any line starting with `.`
		/// and terminates with the `.\r\n` terminator.
		body: Vec<u8>,
	},
	/// `+OK <text>` then close the connection.
	Bye(String),
	/// `-ERR <text>` then close the connection, committing nothing.
	Closing(String),
}

impl Response {
	/// Encode to the exact bytes sent on the wire, including dot-stuffing of
	/// the body and the terminating `.` line for multiline responses.
	pub fn encode(&self) -> Vec<u8> {
		self.wire().flatten().collect()
	}

	/// The bytes of [`Response::encode`] in pieces of bounded size, so a large
	/// message is never held a second time in full.
	pub fn wire(&self) -> super::wire::Wire<'_> {
		super::wire::Wire::new(self)
	}

	/// Whether the connection should close after sending this response.
	pub fn is_final(&self) -> bool {
		matches!(self, Response::Bye(_) | Response::Closing(_))
	}

	/// Whether this is the reply for a message that cannot be read.
	pub fn is_unavailable(&self) -> bool {
		matches!(self, Response::Err(text) if text.starts_with("[SYS/PERM]"))
	}

	/// Whether this is the client's own protocol error (a bad command, a
	/// failed sign-in, an unknown message), the only kind the abuse guard
	/// counts. A `[SYS/...]` reply is a condition of the server or the store.
	pub fn is_client_error(&self) -> bool {
		matches!(self, Response::Err(text) if !text.starts_with("[SYS/"))
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
	Authorization,
	Transaction,
}

struct Message {
	uid: String,
	/// The size announced by the index, in octets.
	size: usize,
	deleted: bool,
}

/// One POP3 connection's protocol state.
pub struct Session<B: Backend> {
	backend: B,
	pending_plain: bool,
	state: State,
	user: Option<String>,
	account: Option<String>,
	/// The identifier the account held when it signed in.
	signed_in: Option<SignedIn>,
	messages: Vec<Message>,
	/// The client peer IP, set by the network layer before the command
	/// loop starts. Drives the per-IP ban store check on every
	/// `USER`/`PASS`/`AUTH PLAIN` attempt.
	peer_ip: Option<std::net::IpAddr>,
	/// Shared per-account counter applied after authentication. `None`
	/// keeps the historical behaviour (no per-account cap).
	per_account_counter: Option<Arc<crate::net::per_account_conn::PerAccountCounter>>,
	/// The slot the session holds on [`Session::per_account_counter`].
	/// Dropping the session releases the slot.
	per_account_slot: Option<crate::net::per_account_conn::PerAccountSlot>,
}

impl<B: Backend> Session<B> {
	/// Whether the account this session signed in as may no longer act. Asked
	/// by the connection loop while it waits for a line.
	pub fn account_withdrawn(&self) -> bool {
		match &self.account {
			Some(account) => !self.backend.session_is_current(account, self.signed_in),
			None => false,
		}
	}

	/// Whether the client has signed in (the TRANSACTION state).
	pub fn is_authenticated(&self) -> bool {
		self.state == State::Transaction
	}

	/// Whether a sign-in is waiting for its password: the client sent
	/// `USER` and the server accepted it, so the replies that follow
	/// belong to that attempt. Accepting a `USER` is not proof that the
	/// client can open the mailbox, because the password that comes next
	/// can still be refused, so it must not clear a streak of failed
	/// sign-ins.
	pub fn sign_in_pending(&self) -> bool {
		self.state == State::Authorization && self.user.is_some()
	}

	/// Start a session in the AUTHORIZATION state.
	pub fn new(backend: B) -> Self {
		Self {
			backend,
			pending_plain: false,
			state: State::Authorization,
			user: None,
			account: None,
			signed_in: None,
			messages: Vec::new(),
			peer_ip: None,
			per_account_counter: None,
			per_account_slot: None,
		}
	}

	/// Set the client peer IP for ban-store enforcement. Called by the
	/// network layer after `accept()`; `None` for in-memory tests.
	pub fn set_peer_ip(&mut self, ip: Option<std::net::IpAddr>) {
		self.peer_ip = ip;
	}

	/// Attach the shared per-account counter this listener enforces.
	pub fn with_per_account_counter(
		mut self,
		counter: Arc<crate::net::per_account_conn::PerAccountCounter>,
	) -> Self {
		self.per_account_counter = Some(counter);
		self
	}

	/// The greeting sent on connect.
	pub fn greeting(&self) -> Response {
		Response::Ok("POP3 ready".to_string())
	}

	/// Consume a client line and return its wire response.
	pub fn handle_line(&mut self, line: &str) -> Response {
		if std::mem::take(&mut self.pending_plain) {
			if line == "*" {
				return Response::Err("authentication cancelled".into());
			}
			return self.auth(Some("PLAIN".into()), Some(line.to_string()));
		}
		match super::command::parse(line) {
			Ok(command) => self.handle(command),
			Err(_) => Response::Err("invalid command".into()),
		}
	}

	/// Drive the session with one parsed command.
	pub fn handle(&mut self, command: Command) -> Response {
		match self.state {
			State::Authorization => self.authorization(command),
			// An account disabled, reset, removed or replaced since sign-in
			// ends the session here, QUIT included: the deletions it marked are not committed.
			State::Transaction => match &self.account {
				Some(account) if !self.backend.session_is_current(account, self.signed_in) => {
					Response::Closing("account no longer available".to_string())
				}
				_ => self.transaction(command),
			},
		}
	}

	fn authorization(&mut self, command: Command) -> Response {
		match command {
			Command::User(name) => {
				self.user = Some(name);
				Response::Ok("send PASS".to_string())
			}
			Command::Pass(pass) => {
				let Some(user) = self.user.clone() else {
					return Response::Err("USER required first".to_string());
				};
				self.login(&user, &pass)
			}
			Command::Auth { mechanism, initial } => self.auth(mechanism, initial),
			Command::Capa => self.capabilities(),
			Command::Quit => Response::Bye("bye".to_string()),
			_ => Response::Err("authenticate first".to_string()),
		}
	}

	fn transaction(&mut self, command: Command) -> Response {
		match command {
			Command::Stat => {
				let (count, octets) = self.totals();
				Response::Ok(format!("{count} {octets}"))
			}
			Command::List(None) => Response::Multiline {
				status: format!("{} messages", self.live_count()),
				body: self.scan_list(|i, m| format!("{} {}\r\n", i + 1, m.size)),
			},
			Command::List(Some(n)) => {
				self.with_message(n, |i, m| Response::Ok(format!("{} {}", i + 1, m.size)))
			}
			Command::Uidl(None) => Response::Multiline {
				status: "unique-id listing".to_string(),
				body: self.scan_list(|i, m| format!("{} {}\r\n", i + 1, m.uid)),
			},
			Command::Uidl(Some(n)) => {
				self.with_message(n, |i, m| Response::Ok(format!("{} {}", i + 1, m.uid)))
			}
			Command::Retr(n) => self.read_message(n, |data| Response::Multiline {
				status: format!("{} octets", data.len()),
				body: data,
			}),
			Command::Top(n, lines) => self.read_message(n, |data| Response::Multiline {
				status: "top".to_string(),
				body: top_of(&data, lines as usize),
			}),
			Command::Dele(n) => self.delete(n),
			Command::Rset => {
				for message in &mut self.messages {
					message.deleted = false;
				}
				Response::Ok(format!("{} messages", self.live_count()))
			}
			Command::Noop => Response::Ok(String::new()),
			Command::Capa => self.capabilities(),
			Command::Quit => {
				let removed: Vec<String> = self
					.messages
					.iter()
					.filter(|m| m.deleted)
					.map(|m| m.uid.clone())
					.collect();
				if let Some(account) = &self.account
					&& !removed.is_empty()
					&& self.backend.remove(account, &removed).is_err()
				{
					// RFC 1939 section 6: the session ends in the update state
					// whether or not the removal succeeded. The messages that
					// could not be removed stay in the maildrop for the next
					// session, and the maildrop lock is released with the close.
					return Response::Closing("some deleted messages not removed".to_string());
				}
				Response::Bye("bye".to_string())
			}
			// USER/PASS/AUTH are meaningless after login.
			Command::User(_) | Command::Pass(_) | Command::Auth { .. } => {
				Response::Err("already authenticated".to_string())
			}
		}
	}

	fn capabilities(&self) -> Response {
		Response::Multiline {
			status: "capability list follows".to_string(),
			body: b"USER\r\nUIDL\r\nTOP\r\nSASL PLAIN\r\n".to_vec(),
		}
	}

	/// SASL AUTH (RFC 5034): list mechanisms or start a PLAIN exchange.
	fn auth(&mut self, mechanism: Option<String>, initial: Option<String>) -> Response {
		let Some(mechanism) = mechanism else {
			return Response::Multiline {
				status: "mechanism list follows".to_string(),
				body: b"PLAIN\r\n".to_vec(),
			};
		};
		if mechanism != "PLAIN" {
			return Response::Err("unsupported SASL mechanism".to_string());
		}
		let Some(initial) = initial else {
			self.pending_plain = true;
			return Response::Continuation;
		};
		self.pending_plain = false;
		let (verdict, id) = match crate::smtp::auth::parse_plain(&initial) {
			Ok(creds) => {
				self.backend
					.verify_identity(&creds.authcid, &creds.password, self.peer_ip)
			}
			Err(_) => (Verdict::Refused, None),
		};
		self.finish_login(verdict, id)
	}

	/// Verify a USER/PASS login and, on success, open the mailbox.
	fn login(&mut self, user: &str, pass: &str) -> Response {
		let (verdict, id) = self.backend.verify_identity(user, pass, self.peer_ip);
		self.finish_login(verdict, id)
	}

	/// End a login: open the mailbox, refuse with one message whatever was
	/// wrong, or ask to try again when the server had no room to check.
	fn finish_login(&mut self, verdict: Verdict, id: Option<SignedIn>) -> Response {
		match verdict {
			Verdict::Admitted { account, .. } => {
				self.signed_in = id;
				self.complete_login(account)
			}
			Verdict::Refused => {
				// No oracle: same message whether user or pass was wrong.
				self.user = None;
				Response::Err(AUTH_FAILED.to_string())
			}
			Verdict::Busy => {
				self.user = None;
				Response::Err("[SYS/TEMP] try again later".to_string())
			}
		}
	}

	/// Load `account`'s mailbox and enter the transaction state.
	fn complete_login(&mut self, account: String) -> Response {
		// `max_connections_per_account` (default 10 per
		// (account, IP) and 50 in total). Applied after the backend
		// admits the credentials but before the mailbox is loaded so a
		// refused connection does not touch the mail store. The slot
		// lives on the session; dropping the session releases it.
		if let (Some(counter), Some(peer)) = (&self.per_account_counter, self.peer_ip) {
			match counter.try_acquire(&account, peer) {
				Ok(slot) => self.per_account_slot = Some(slot),
				Err(_) => {
					return Response::Err(
						"[IN-USE] Too many concurrent connections for this account".into(),
					);
				}
			}
		}
		if let Some(closing) = self.withdrawn_account(&account) {
			return closing;
		}
		let mut index = self.backend.list(&account);
		if let Some(closing) = self.withdrawn_account(&account) {
			return closing;
		}
		if index.len() > MAX_SESSION_MESSAGES {
			// The newest stay reachable; the oldest are not listed.
			index.drain(..index.len() - MAX_SESSION_MESSAGES);
		}
		self.messages = index
			.into_iter()
			.map(|(uid, size)| Message {
				uid,
				size,
				deleted: false,
			})
			.collect();
		let count = self.messages.len();
		self.account = Some(account);
		self.state = State::Transaction;
		Response::Ok(format!("mailbox ready, {count} messages"))
	}

	/// The answer when the account no longer holds the identifier it signed
	/// in with: the per-account slot goes back, so the account that took the
	/// name can connect, and the session ends without naming the mailbox.
	///
	/// It is asked twice around the mailbox listing, because the account can
	/// be replaced while the listing runs: a check only before the listing
	/// would open the mailbox of an account that is already gone, and a
	/// check only after it would hand out the listing of a replaced account.
	fn withdrawn_account(&mut self, account: &str) -> Option<Response> {
		if self.backend.session_is_current(account, self.signed_in) {
			return None;
		}
		self.per_account_slot = None;
		Some(Response::Closing("account no longer available".to_string()))
	}

	fn totals(&self) -> (usize, usize) {
		self.messages
			.iter()
			.filter(|m| !m.deleted)
			.fold((0, 0), |(c, o), m| (c + 1, o + m.size))
	}

	fn live_count(&self) -> usize {
		self.messages.iter().filter(|m| !m.deleted).count()
	}

	/// Build a multiline body from every live message, 1-based index.
	fn scan_list(&self, format: impl Fn(usize, &Message) -> String) -> Vec<u8> {
		let mut body = Vec::new();
		for (i, message) in self.messages.iter().enumerate() {
			if !message.deleted {
				body.extend_from_slice(format(i, message).as_bytes());
			}
		}
		body
	}

	/// Resolve a 1-based message number to a live message, or `-ERR`.
	fn with_message(&self, number: u32, ok: impl Fn(usize, &Message) -> Response) -> Response {
		match self.live_message(number) {
			Some(index) => ok(index, &self.messages[index]),
			None => Response::Err("no such message".to_string()),
		}
	}

	/// Read message `number` from the backend and answer with `ok`. The
	/// bytes live only for this command.
	fn read_message(&self, number: u32, ok: impl FnOnce(Vec<u8>) -> Response) -> Response {
		let Some(index) = self.live_message(number) else {
			return Response::Err("no such message".to_string());
		};
		let Some(account) = &self.account else {
			return Response::Err("no such message".to_string());
		};
		match self.backend.fetch(account, &self.messages[index].uid) {
			Some(data) if data.len() <= MAX_MESSAGE_OCTETS => ok(data),
			_ => Response::Err("[SYS/PERM] message unavailable".to_string()),
		}
	}

	fn delete(&mut self, number: u32) -> Response {
		match self.live_message(number) {
			Some(index) => {
				self.messages[index].deleted = true;
				Response::Ok(format!("message {number} deleted"))
			}
			None => Response::Err("no such message".to_string()),
		}
	}

	/// The slice index for a 1-based message number that is in range and not
	/// already deleted.
	fn live_message(&self, number: u32) -> Option<usize> {
		let index = (number as usize).checked_sub(1)?;
		self.messages
			.get(index)
			.filter(|m| !m.deleted)
			.map(|_| index)
	}
}

/// The headers plus the first `lines` lines of the body, per the TOP command.
/// Headers and body are split on the first blank line.
fn top_of(data: &[u8], lines: usize) -> Vec<u8> {
	let text = data;
	let split = find_header_end(text);
	let (headers, body) = text.split_at(split);
	let mut out = headers.to_vec();
	for line in body.split_inclusive(|&b| b == b'\n').take(lines) {
		out.extend_from_slice(line);
	}
	out
}

/// Index just past the header/body separator (the blank line), or the end.
fn find_header_end(data: &[u8]) -> usize {
	if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
		return pos + 4;
	}
	if let Some(pos) = data.windows(2).position(|w| w == b"\n\n") {
		return pos + 2;
	}
	data.len()
}

#[cfg(test)]
mod tests;

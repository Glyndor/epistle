//! IMAP session state machine (sans-IO).

use std::sync::Arc;

use super::command::{Command, FetchItem, Line, ParseError, SearchKey, StoreMode, Tagged};
use super::mailbox;
use crate::smtp::directory::Directory;
use crate::smtp::directory::hash_gate::Verdict;

mod auth;
pub(crate) mod base_subject;
mod commands;
mod condstore;
mod dispatch;
mod fetch;
mod helpers;
mod list_status;
mod mailboxes;
mod response;
pub(crate) mod search_content;
pub(crate) mod search_fields;
pub(crate) mod search_header;
mod sort_keys;
mod state;
pub(crate) mod thread_references;

pub(crate) use auth::parse_bearer;

pub(in crate::imap::session) use response::{
	ResponseCode, bad_state, tagged_bad, tagged_no, untagged_bad,
};
pub use state::{
	DEFAULT_QUOTA_BYTES, Output, PendingCommand, PendingLiteral, SavedSearch, Session, State,
};

/// The size of the non-synchronizing literal a rejected command line ends
/// with (RFC 7888 §4): bytes the client has already sent, which a rejection
/// must discard. The tail is read whether or not the line has a tag.
fn sent_literal(line: &str) -> Option<usize> {
	super::command::literal_announcement_in_tail(line)
		.filter(|literal| !literal.synchronizing)
		.map(|literal| literal.size)
}

fn mailbox_failure_code(error: &std::io::Error) -> ResponseCode {
	match error.kind() {
		std::io::ErrorKind::AlreadyExists => ResponseCode::AlreadyExists,
		std::io::ErrorKind::NotFound => ResponseCode::NonExistent,
		std::io::ErrorKind::InvalidInput => ResponseCode::Cannot,
		_ => ResponseCode::ServerBug,
	}
}

/// The tagged `NO` for a failed mailbox operation. A message that already
/// opens with its own code (`[HASCHILDREN]`) keeps it: a reply carries one.
pub(in crate::imap::session) fn mailbox_failure(tag: &str, error: &std::io::Error) -> Output {
	let text = error.to_string();
	if text.starts_with('[') {
		return Output::text(format!("{tag} NO {text}\r\n"));
	}
	tagged_no(tag, mailbox_failure_code(error), &text)
}

impl Session {
	#[cfg(test)]
	fn rev2_enabled(&self) -> bool {
		self.imap4rev2
	}

	/// The greeting sent when the connection opens.
	pub fn greeting(&self) -> Output {
		Output::text(format!(
			"* OK [CAPABILITY {}] {} IMAP4rev2 ready\r\n",
			self.capabilities(),
			self.hostname
		))
	}

	/// Feed one command line (CRLF stripped). A command whose arguments carry
	/// a literal takes several calls: its literal is collected by the network
	/// layer, and each line after it continues the same command.
	pub fn command_line(&mut self, line: &str) -> Output {
		if let Some(command) = self.pending_command.take() {
			return self.continue_literal_command(command, line);
		}
		if line.len() > super::command::MAX_COMMAND_LINE {
			// A non-synchronizing literal announced by the line is already on the
			// wire: its payload is discarded, as for a malformed line.
			let mut output = untagged_bad(ResponseCode::ClientBug, "malformed command");
			output.discard_literal = sent_literal(line);
			return output;
		}
		if let Some(output) = self.start_literal_command(line) {
			return output;
		}
		self.run_line(line)
	}

	/// Answer a line that is not UTF-8, which the network layer refuses
	/// without giving it to the session. A command still waiting for the
	/// rest of its line ends here with a tagged BAD, so the next line is
	/// not run as the rest of it.
	pub fn non_utf8_line(&mut self) -> Output {
		match self.pending_command.take() {
			Some(command) => tagged_bad(&command.tag, ResponseCode::ClientBug, "non-ASCII command"),
			None => untagged_bad(ResponseCode::ClientBug, "non-ASCII command"),
		}
	}

	/// Parse one complete command line and run it.
	fn run_line(&mut self, line: &str) -> Output {
		let tagged = match super::command::parse_line(line, self.append_limit) {
			Ok(Line::Command(tagged)) => tagged,
			Ok(Line::Login(request)) => {
				return self.login(&request.tag, request.username(), request.password());
			}
			Ok(Line::Authenticate(request)) => {
				return self.auth(&request.tag, &request.mechanism, request.initial);
			}
			Err(ParseError::Malformed) => {
				// A line without a tag, such as `x{19+}`, is refused without
				// one, and its non-synchronizing literal is already on the
				// wire: it is discarded like a rejected command's.
				let mut output = untagged_bad(ResponseCode::ClientBug, "malformed command");
				output.discard_literal = sent_literal(line);
				return output;
			}
			Err(ParseError::Unknown(tag)) => {
				return tagged_bad(&tag, ResponseCode::ClientBug, "unknown command");
			}
			Err(ParseError::BadArguments(tag)) => {
				// RFC 7888 §4: when an APPEND/REPLACE command fails to parse
				// but the line announced a non-synchronizing literal, the
				// payload is already on the wire and must be discarded so it
				// does not arrive as the next command.
				let mut output = tagged_bad(&tag, ResponseCode::ClientBug, "invalid arguments");
				output.discard_literal = sent_literal(line);
				return output;
			}
			Err(ParseError::TooBig(tag)) => {
				// A non-synchronizing literal above the limit never gets
				// here from the network layer, which closes the connection
				// instead of reading it; the drain covers direct callers.
				let mut output =
					Output::text(format!("{tag} NO [TOOBIG] message exceeds APPENDLIMIT\r\n"));
				output.discard_literal = sent_literal(line);
				return output;
			}
		};
		self.apply_enabling_condstore(tagged)
	}

	fn login(&mut self, tag: &str, username: &str, password: &str) -> Output {
		if !self.tls_active {
			return tagged_no(tag, ResponseCode::PrivacyRequired, "STARTTLS first");
		}
		let State::NotAuthenticated { login_failures } = &mut self.state else {
			return bad_state(tag, "already authenticated");
		};
		let verdict = self.directory.authenticate_verdict(
			username,
			password,
			self.peer_ip,
			self.auth_protocol,
		);
		match verdict {
			Verdict::Admitted { account, label } => {
				self.auth_success(tag, account, label, "LOGIN completed")
			}
			Verdict::Busy => tagged_no(tag, ResponseCode::Unavailable, "Try again later"),
			Verdict::Refused => {
				*login_failures += 1;
				let response = format!(
					"{tag} NO [{}] LOGIN failed\r\n",
					ResponseCode::AuthenticationFailed.value()
				);
				if *login_failures >= 3 {
					Output::closing(format!("* BYE too many failures\r\n{response}"))
				} else {
					Output::text(response)
				}
			}
		}
	}

	/// Whether the client has signed in.
	pub fn is_authenticated(&self) -> bool {
		self.account().is_some()
	}

	/// Take `directory` as the account rules of the next line, as the
	/// network layer hands in the live one before each line. A session
	/// that has signed in keeps the directory it had: its withdrawal is
	/// watched on the live handle.
	pub(crate) fn with_directory(mut self, directory: Arc<Directory>) -> Self {
		if self.account().is_none() {
			self.directory = directory;
		}
		self
	}

	/// The account the client signed in as and the identifier it held then,
	/// `None` before sign-in.
	pub(crate) fn signed_in_identity(&self) -> Option<(&str, crate::smtp::directory::SignedIn)> {
		self.account().zip(self.signed_in)
	}

	fn account(&self) -> Option<&str> {
		match &self.state {
			State::NotAuthenticated { .. } => None,
			State::Authenticated { account } | State::Selected { account, .. } => Some(account),
		}
	}

	/// Whether a `$`-using command is acceptable: the saved set exists and
	/// its kind matches `uid_kind`. Empty after a consumed search or a
	/// missing save — the caller answers `NO` to the client.
	fn saved_search_ok(&self, uid_kind: bool) -> bool {
		matches!(self.saved_search, Some(ref s) if s.are_uids == uid_kind)
	}

	fn mailbox_op(
		&mut self,
		tag: &str,
		verb: &str,
		operation: impl FnOnce(&std::path::Path, &str) -> std::io::Result<()>,
	) -> Output {
		let Some(account) = self.account().map(str::to_string) else {
			return bad_state(tag, "not authenticated");
		};
		match operation(&self.data_dir, &account) {
			Ok(()) => Output::text(format!("{tag} OK {verb} completed\r\n")),
			Err(error) => mailbox_failure(tag, &error),
		}
	}

	/// ENABLE (RFC 5161): echo only the extensions we support (RFC 7162).
	fn enable(&mut self, tag: &str, capabilities: &[String]) -> Output {
		if self.account().is_none() {
			return bad_state(tag, "ENABLE only after authentication");
		}
		// UIDONLY (RFC 9586) must be enabled before a mailbox is selected.
		if capabilities
			.iter()
			.any(|c| c.eq_ignore_ascii_case("UIDONLY"))
			&& matches!(self.state, State::Selected { .. })
		{
			return bad_state(tag, "UIDONLY not allowed when selected");
		}
		let enabled: Vec<&str> = capabilities
			.iter()
			.filter_map(|cap| match cap.to_ascii_uppercase().as_str() {
				"IMAP4REV2" => {
					self.imap4rev2 = true;
					Some("IMAP4rev2")
				}
				"CONDSTORE" => Some("CONDSTORE"),
				"QRESYNC" => Some("QRESYNC"),
				"UIDONLY" => {
					self.uidonly = true;
					Some("UIDONLY")
				}
				"UTF8=ACCEPT" => {
					self.utf8_accept = true;
					Some("UTF8=ACCEPT")
				}
				_ => None,
			})
			.collect();
		Output::text(format!(
			"* ENABLED {}\r\n{tag} OK ENABLE completed\r\n",
			enabled.join(" ")
		))
	}

	/// Called by the network layer when an IDLE ends with DONE.
	pub fn idle_done(&mut self) -> Output {
		match self.idle_tag.take() {
			Some(tag) => Output::text(format!("{tag} OK IDLE terminated\r\n")),
			None => bad_state("*", "not idling"),
		}
	}

	/// NOOP (RFC 9051 §7.1.2). The only required reply is the tagged OK,
	/// but NOOP is the client's poll: it carries every change to the
	/// SELECTed mailbox since the client last heard about it, as EXPUNGE,
	/// FETCH FLAGS and EXISTS (see [`Self::sync_selected`]).
	fn noop(&mut self, tag: &str) -> Output {
		let updates = self.sync_selected(true);
		Output::text(format!("{updates}{tag} OK NOOP completed\r\n"))
	}

	/// `(account, mailbox)` for the SELECTed state, or `None` for any
	/// other state. Cloned names release the mutable borrow on
	/// `self.state` so the caller can re-borrow as needed.
	fn selected_pair(&self) -> Option<(String, String)> {
		match &self.state {
			State::Selected {
				account, mailbox, ..
			} => Some((account.clone(), mailbox.clone())),
			_ => None,
		}
	}
}

#[cfg(test)]
pub(crate) mod tests;

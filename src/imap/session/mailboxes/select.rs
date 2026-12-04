//! IMAP SELECT/EXAMINE/CLOSE/UNSELECT (RFC 9051 §6.3, RFC 3691).

use super::super::commands::codes;
use super::super::state::State;
use super::super::{Output, Session, mailbox};

/// Build the `* FLAGS (...)` line that lists the five system flags and
/// every `keyword` carried by some message in the mailbox. The line
/// ends with `\r\n`. Both SELECT/EXAMINE (§6.3.1) and the side-channel
/// FLAGS update every other command may need to emit use the same
/// shape so a client that tracks the per-mailbox keyword set from the
/// last FLAGS it saw never sees a FETCH (or APPEND completion) carry
/// a keyword it was never told about (§7.3.5).
pub(in crate::imap::session) fn flags_line_for(keyword_tokens: &[String]) -> String {
	if keyword_tokens.is_empty() {
		"FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n".to_string()
	} else {
		// Safe to interpolate `join` output into the format: tokens are
		// already validated keywords (the `Flag::parse` path rejects
		// anything with spaces or non-atom bytes), so the result is a
		// single well-formed atom run.
		format!(
			"FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft {})\r\n",
			keyword_tokens.join(" ")
		)
	}
}

/// Move a Selected state to Authenticated on a failed SELECT/EXAMINE, keeping
/// the authenticated account binding intact. Returns `true` when a mailbox
/// was selected and the caller must include `[CLOSED]` in its tagged NO
/// response (RFC 9051 §6.3.2 / §7.1).
fn deselect_for_failed_select(state: &mut State) -> bool {
	match state {
		State::Selected { account, .. } => {
			let prior = std::mem::take(account);
			*state = State::Authenticated { account: prior };
			true
		}
		_ => false,
	}
}

impl Session {
	/// CHECK (RFC 3501 §6.4.1): a checkpoint, and like NOOP a point where
	/// the client hears what changed in the mailbox.
	pub(in crate::imap::session) fn check(&mut self, tag: &str) -> Output {
		if matches!(self.state, State::Selected { .. }) {
			let updates = self.sync_selected(true);
			Output::text(format!("{updates}{tag} OK CHECK completed\r\n"))
		} else {
			Output::text(format!("{tag} BAD no mailbox selected\r\n"))
		}
	}

	pub(in crate::imap::session) fn select(
		&mut self,
		tag: &str,
		mailbox: &str,
		read_only: bool,
		qresync: Option<(u32, u64)>,
	) -> Output {
		let Some(account) = self.account().map(str::to_string) else {
			return Output::text(format!("{tag} BAD not authenticated\r\n"));
		};
		if !mailbox::exists(&self.data_dir, &account, mailbox) {
			// RFC 9051 §6.3.2: a failed SELECT deselects. The NO response
			// carries [CLOSED] when a mailbox was selected beforehand, so a
			// client that races a SELECT sees the boundary between the two.
			let closed = deselect_for_failed_select(&mut self.state);
			self.saved_search = None;
			// A reply carries one code: [CLOSED] when it applies, else the cause.
			return Output::text(format!(
				"{tag} NO {} no such mailbox\r\n",
				if closed { "[CLOSED]" } else { "[NONEXISTENT]" }
			));
		}
		let snapshot = match self.open_snapshot(&account, mailbox) {
			Ok(snapshot) => snapshot,
			Err(_) => {
				// Same deselection discipline as a missing mailbox: a snapshot
				// that cannot be opened is not the selected mailbox, and the
				// session moves back to authenticated.
				let closed = deselect_for_failed_select(&mut self.state);
				self.saved_search = None;
				return Output::text(format!(
					"{tag} NO {} cannot open mailbox\r\n",
					if closed { "[CLOSED]" } else { "[SERVERBUG]" }
				));
			}
		};
		let mailbox_id = match snapshot.mailbox_id() {
			Ok(id) => id,
			Err(_) => {
				// An id that is not recorded is not announced: same
				// deselection as a snapshot that cannot be opened.
				let closed = deselect_for_failed_select(&mut self.state);
				self.saved_search = None;
				return Output::text(format!(
					"{tag} NO {} {}\r\n",
					if closed { "[CLOSED]" } else { "[SERVERBUG]" },
					super::super::list_status::MAILBOX_ID_UNAVAILABLE
				));
			}
		};
		// QRESYNC: report vanished UIDs, but only if UIDVALIDITY still matches.
		let vanished = match qresync {
			Some((uid_validity, modseq)) if uid_validity == snapshot.uid_validity() => {
				let uids = snapshot.vanished_since(modseq);
				if uids.is_empty() {
					String::new()
				} else {
					format!("* VANISHED (EARLIER) {}\r\n", codes::uid_set(&uids))
				}
			}
			_ => String::new(),
		};
		// FLAGS advertises the system flags plus every user keyword currently
		// in use in the mailbox (RFC 9051 §6.3.1: the response lists the
		// flags the client can set on a message). PERMANENTFLAGS carries the
		// five system flags and the `\*` marker so the client may introduce
		// new keywords via STORE.
		let keyword_tokens: Vec<String> = {
			let mut all = Vec::new();
			for message in snapshot.messages() {
				for keyword in mailbox::keywords_in(&message.flags) {
					all.push(keyword.as_str().to_string());
				}
			}
			let mut seen: Vec<String> = Vec::new();
			all.retain(|name| {
				let fresh = !seen.iter().any(|s| s.eq_ignore_ascii_case(name));
				if fresh {
					seen.push(name.clone());
				}
				fresh
			});
			all
		};
		let flags_line = format!("* {}", flags_line_for(&keyword_tokens));
		// The store does not assign recent-message ownership to sessions.
		// RFC 3501 permits reporting no recent messages to any client.
		let mut legacy = String::new();
		if !self.imap4rev2 {
			legacy.push_str("* 0 RECENT\r\n");
			if let Some(first) = snapshot
				.messages()
				.position(|m| !m.flags.contains(&mailbox::Flag::Seen))
			{
				legacy.push_str(&format!(
					"* OK [UNSEEN {}] first unseen message\r\n",
					first + 1
				));
			}
		}
		let response = format!(
			"* {count} EXISTS\r\n\
			 {legacy}\
			 * OK [UIDVALIDITY {validity}] UIDs valid\r\n\
			 * OK [UIDNEXT {next}] predicted next UID\r\n\
			 * OK [MAILBOXID ({mailbox_id})] mailbox object id\r\n\
			 * OK [HIGHESTMODSEQ {modseq}] highest mod-sequence\r\n\
			 {flags_line}\
			 * OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft \\*)] limits\r\n\
			 {vanished}{tag} OK [{mode}] {verb} completed\r\n",
			count = snapshot.len(),
			validity = snapshot.uid_validity(),
			next = snapshot.uid_next(),
			modseq = snapshot.highest_modseq(),
			mode = if read_only { "READ-ONLY" } else { "READ-WRITE" },
			verb = if read_only { "EXAMINE" } else { "SELECT" },
		);
		self.state = State::Selected {
			account,
			mailbox: mailbox.to_string(),
			snapshot,
			read_only,
		};
		// RFC 5182 §2.1: a successful SELECT resets the search result
		// variable to the empty sequence. Per #976 we also clear on
		// CLOSE and UNSELECT, both of which leave the selected state.
		self.saved_search = None;
		Output::text(response)
	}

	pub(in crate::imap::session) fn close(&mut self, tag: &str) -> Output {
		match &mut self.state {
			State::Selected {
				snapshot,
				read_only,
				account,
				..
			} => {
				// RFC 9051 §6.4.1: CLOSE on a read-write selection silently
				// expunges every \Deleted message; on EXAMINE (read-only) it
				// expunges nothing. Either way no untagged EXPUNGE responses
				// are sent, the session returns to authenticated.
				if !*read_only {
					let _ = snapshot.expunge();
				}
				let prev = std::mem::take(account);
				self.state = State::Authenticated { account: prev };
				self.saved_search = None;
				Output::text(format!("{tag} OK CLOSE completed\r\n"))
			}
			_ => Output::text(format!("{tag} BAD no mailbox selected\r\n")),
		}
	}

	/// UNSELECT (RFC 3691): leave the mailbox without expunging \Deleted.
	pub(in crate::imap::session) fn unselect(&mut self, tag: &str) -> Output {
		match &self.state {
			State::Selected { account, .. } => {
				self.state = State::Authenticated {
					account: account.clone(),
				};
				self.saved_search = None;
				Output::text(format!("{tag} OK UNSELECT completed\r\n"))
			}
			_ => Output::text(format!("{tag} BAD no mailbox selected\r\n")),
		}
	}
}

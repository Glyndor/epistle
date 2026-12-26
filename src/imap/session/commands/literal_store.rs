//! Storing the message an APPEND or REPLACE carried: the literal that
//! arrived is written to the mailbox and the client's view of it is brought
//! up to date. [`super::literal`] starts the exchange.

use super::super::mailbox;
use super::super::state::State;
use super::super::{Output, PendingLiteral, Session};
use super::codes;
use crate::util::blocking::may_block;
use crate::util::mailbox_path;

/// Whether `selected` and `mailbox` name one mailbox. Names are compared
/// exactly, except that INBOX is the same in any case (RFC 9051 §5.1).
fn same_mailbox(selected: &str, mailbox: &str) -> bool {
	let selected = mailbox_path::canonical(selected);
	let mailbox = mailbox_path::canonical(mailbox);
	if selected.eq_ignore_ascii_case("INBOX") {
		return mailbox.eq_ignore_ascii_case("INBOX");
	}
	selected == mailbox
}

impl Session {
	/// Called by the network layer with the complete APPEND/REPLACE literal.
	pub fn literal_done(&mut self, data: &[u8]) -> Output {
		if let Some(command) = self.pending_command.take() {
			return self.literal_argument(command, data);
		}
		let Some(pending) = self.pending_append.take() else {
			return Output::text("* BAD [CLIENTBUG] unexpected literal\r\n".to_string());
		};
		let PendingLiteral {
			tag,
			mailbox,
			flags,
			date,
			replace,
			binary,
		} = pending;
		let encoded = binary
			.then(|| crate::imap::binary_append::encode_binary_parts(data))
			.flatten();
		let data = encoded.as_deref().unwrap_or(data);
		let Some(account) = self.account().map(str::to_string) else {
			return Output::text(format!("{tag} BAD not authenticated\r\n"));
		};
		let verb = if replace.is_some() {
			"REPLACE"
		} else {
			"APPEND"
		};
		// The dedup fast path for client-side APPENDs to the `Sent`
		// folder: when the literal carries a Message-ID the server
		// already saved in the last 24 hours, the server returns the
		// existing UID as if the APPEND had landed, but does not
		// write a second copy. REPLACE always stores the literal as
		// the replacement of its target message; the dedup is an
		// APPEND-only path so the IMAP4rev2 sequence number for the
		// replacement stays coherent.
		if replace.is_none()
			&& crate::imap::special_use::Roles::load(&self.data_dir, &account).role_of(&mailbox)
				== Some(crate::imap::special_use::Role::Sent)
			&& let Some(message_id) = crate::storage::first_message_id(data)
		{
			let dedup_outcome = self.append_skip_stored_sent(&tag, &account, &mailbox, &message_id);
			match dedup_outcome {
				Some(output) => return output,
				None => {
					// Guard said "not recent": fall through to the
					// normal APPEND path.
				}
			}
		}
		// Quota enforcement (RFC 9208), repeated under the account's
		// admission lock. The check that ran before the literal was read
		// is stale by now: another path may have stored a message in the
		// meantime. The check and the write are one step here, so two
		// APPENDs of one account at the same moment cannot both pass the
		// check and leave the account over its quota. The lock is the one
		// the delivery path takes, and it is not held while the literal
		// travels: only around this check and this write. The wait for it and
		// the work under it hand the runtime worker over.
		let stored = may_block(|| -> Result<uuid::Uuid, String> {
			let lock = crate::smtp::quota::delivery_lock_for(&self.data_dir, &account);
			let _admission = lock.lock().unwrap_or_else(|e| e.into_inner());
			let size = data.len() as u64;
			// The reservations of uploads first, the usage after: see
			// `crate::smtp::quota::reserve`.
			let reserved = crate::smtp::quota::reserved_bytes(&self.data_dir, &account);
			if self.effective_quota().is_some_and(|limit| {
				mailbox::account_usage(&self.data_dir, &account, &self.crypto)
					.saturating_add(reserved)
					.saturating_add(size)
					> limit
			}) {
				return Err(format!("{tag} NO [OVERQUOTA] storage quota exceeded\r\n"));
			}
			mailbox::append_dated(
				&self.data_dir,
				&account,
				&mailbox,
				&flags,
				date,
				data,
				&self.crypto,
			)
			.map_err(|_| format!("{tag} NO [SERVERBUG] {verb} failed\r\n"))
		});
		let id = match stored {
			Ok(id) => id,
			Err(reply) => return Output::text(reply),
		};
		// UIDPLUS: report the UIDVALIDITY and UID assigned (RFC 4315).
		let code = match mailbox::appenduid(&self.data_dir, &account, &mailbox, id, &self.crypto) {
			Some((validity, uid)) => format!("[APPENDUID {validity} {uid}] "),
			None => String::new(),
		};
		// RFC 9051 §7.4: a successful APPEND (or the append half of REPLACE)
		// on the SELECTed mailbox must announce the new message count via an
		// untagged `* N EXISTS` before the tagged completion. Dovecot's
		// imaptest maintains the mailbox's per-session message count and
		// the per-mailbox keyword set from the untagged responses, and
		// surfaces the missing line as `Missing N untagged replies`.
		// The live snapshot is refreshed here so a STORE or FETCH that
		// follows the APPEND inside the same command sees the new message.
		let prelude = self.append_update_selected(&mailbox);
		match replace {
			None => Output::text(format!("{prelude}{tag} OK {code}APPEND completed\r\n")),
			Some((selected, seq)) => {
				let expunge = self.replace_expunge_response(&tag, &selected, &mailbox, seq);
				Output::text(format!(
					"{prelude}{expunge}{tag} OK {code}REPLACE completed\r\n"
				))
			}
		}
	}

	/// Try the dedup fast path: when the guard says the server already
	/// stored a copy of `message_id` in the last 24 hours and the
	/// on-disk scan still finds it in `Sent`, return an `OK
	/// [APPENDUID ...]` reply that points the client at the existing
	/// copy. Returns `None` when the guard has no entry or the on-disk
	/// scan fails (the caller falls through to the normal APPEND
	/// path).
	fn append_skip_stored_sent(
		&mut self,
		tag: &str,
		account: &str,
		mailbox: &str,
		message_id: &str,
	) -> Option<Output> {
		let guard = crate::storage::save_sent::Guard::open(&self.data_dir, account)
			.map_err(|error| {
				tracing::warn!(
					account = %crate::log_id::account(account),
					%error,
					"save_sent: cannot open the dedup guard; falling back to APPEND"
				);
				error
			})
			.ok()?;
		guard.is_recent(message_id).ok()?.as_ref()?;
		let (validity, uid) = mailbox::appenduid_for_message_id(
			&self.data_dir,
			account,
			mailbox,
			message_id,
			&self.crypto,
		)?;
		let code = format!("[APPENDUID {validity} {uid}] ");
		let prelude = self.append_update_selected(mailbox);
		Some(Output::text(format!(
			"{prelude}{tag} OK {code}APPEND completed\r\n"
		)))
	}

	/// Bring the client up to date when the APPEND/REPLACE target is the
	/// SELECTed mailbox, so it hears `* N EXISTS` for the new message and
	/// anything else that changed, and a STORE or FETCH that follows sees
	/// the new message. Returns the empty string when no mailbox is
	/// selected or the target is a different one.
	fn append_update_selected(&mut self, mailbox: &str) -> String {
		match &self.state {
			State::Selected {
				mailbox: selected, ..
			} if selected.eq_ignore_ascii_case(mailbox) => self.sync_selected(true),
			_ => String::new(),
		}
	}

	/// Finish REPLACE: bring the client up to date with the selected mailbox,
	/// then expunge the source message from it. The new message is already
	/// appended.
	fn replace_expunge_response(
		&mut self,
		tag: &str,
		selected: &str,
		mailbox: &str,
		uid: u32,
	) -> String {
		// The client counts every message of the selected mailbox, so the
		// expunges and arrivals other sessions made there are reported before
		// the one this REPLACE makes. An APPEND into the selected mailbox has
		// reported them already.
		let mut response = if same_mailbox(selected, mailbox) {
			String::new()
		} else {
			self.sync_selected(true)
		};
		let uidonly = self.uidonly;
		let State::Selected { snapshot, .. } = &mut self.state else {
			return format!("{tag} NO [SERVERBUG] REPLACE failed\r\n");
		};
		// Remove by UID, not by sequence: a concurrent expunge in
		// another session could have removed the message that was at
		// this UID's slot, but no other UID ever takes the same value.
		// Removing by sequence here would silently delete whichever
		// message now occupies the slot. REPLACE also does not require
		// the client to have set \Deleted on the target, so the
		// generic expunge path (which only removes \Deleted messages)
		// would not work.
		// The target is removed from the synced snapshot, so the sequence number
		// reported is the slot it occupies at that moment. With the original
		// message already gone (reordered by a concurrent expunge) nothing is
		// removed here, and the sync above has reported that expunge already.
		let removed = match snapshot.remove_uids_unarchived(&[uid]) {
			Ok(removed) => removed,
			Err(_) => return format!("{tag} NO [SERVERBUG] REPLACE failed\r\n"),
		};
		if uidonly && !removed.is_empty() {
			response.push_str(&format!("* VANISHED {}\r\n", codes::uid_set(&[uid])));
		} else {
			for sequence in removed {
				response.push_str(&format!("* {sequence} EXPUNGE\r\n"));
			}
		}
		response
	}

	/// Reject an APPEND/REPLACE whose literal was not followed by CRLF
	/// (RFC 9051 §6.3.2). The literal body is discarded and the message
	/// is not stored: this is called by the server after it has read both
	/// the literal bytes and the two trailer bytes, before any side effect
	/// on the mailbox.
	pub fn literal_bad_trailer(&mut self) -> Output {
		let Some(pending) = self.pending_append.take() else {
			return Output::text("* BAD [CLIENTBUG] unexpected literal\r\n".to_string());
		};
		let verb = if pending.replace.is_some() {
			"REPLACE"
		} else {
			"APPEND"
		};
		Output::text(format!(
			"{} BAD [CLIENTBUG] {} literal must be followed by CRLF\r\n",
			pending.tag, verb
		))
	}
}

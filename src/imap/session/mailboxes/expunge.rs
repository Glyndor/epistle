//! IMAP EXPUNGE and UID EXPUNGE (RFC 9051 §6.4.5, RFC 4315).

use std::collections::HashSet;

use super::super::super::command::SequenceSet;
use super::super::commands::codes::uid_set;
use super::super::mailbox::{Flag, Snapshot};
use super::super::state::State;
use super::super::{Output, Session};

impl Session {
	pub(in crate::imap::session) fn expunge(&mut self, tag: &str) -> Output {
		let uidonly = self.uidonly;
		let State::Selected {
			snapshot,
			read_only,
			..
		} = &mut self.state
		else {
			return Output::text(format!("{tag} BAD no mailbox selected\r\n"));
		};
		if *read_only {
			return Output::text(format!("{tag} NO [CANNOT] mailbox is read-only\r\n"));
		}
		// UIDONLY reports VANISHED with UIDs, captured before they are removed.
		let deleted_uids: Vec<u32> = snapshot
			.messages()
			.filter(|m| m.flags.contains(&Flag::Deleted))
			.map(|m| m.uid)
			.collect();
		match snapshot.expunge() {
			Ok(expunged) => {
				let vanished = removed_among(snapshot, &deleted_uids);
				let response = expunge_response(uidonly, &expunged, &vanished);
				Output::text(format!("{response}{tag} OK EXPUNGE completed\r\n"))
			}
			Err(_) => Output::text(format!("{tag} NO [SERVERBUG] EXPUNGE failed\r\n")),
		}
	}

	pub(in crate::imap::session) fn uid_expunge(
		&mut self,
		tag: &str,
		sequence: &SequenceSet,
	) -> Output {
		let uidonly = self.uidonly;
		// Capture the SEARCHRES `$` set before the mutable borrow of
		// `self.state`. UID EXPUNGE always matches against UIDs, so the
		// resolved saved set is the stored UIDs verbatim (expunged entries
		// are filtered out below when matching the requested set).
		let saved = self
			.saved_search
			.as_ref()
			.filter(|s| s.are_uids)
			.map(|s| s.uids.clone())
			.unwrap_or_default();
		let State::Selected {
			snapshot,
			read_only,
			..
		} = &mut self.state
		else {
			return Output::text(format!("{tag} BAD no mailbox selected\r\n"));
		};
		if *read_only {
			return Output::text(format!("{tag} NO [CANNOT] mailbox is read-only\r\n"));
		}
		let max_uid = snapshot.messages().map(|m| m.uid).max().unwrap_or(0);
		let uids: Vec<u32> = snapshot
			.messages()
			.map(|m| m.uid)
			.filter(|uid| sequence.contains(*uid, max_uid, &saved))
			.collect();
		let selected: HashSet<u32> = uids.iter().copied().collect();
		// The UIDs actually removed are the in-set ones flagged \Deleted.
		let deleted_uids: Vec<u32> = snapshot
			.messages()
			.filter(|m| m.flags.contains(&Flag::Deleted) && selected.contains(&m.uid))
			.map(|m| m.uid)
			.collect();
		match snapshot.expunge_uids(&uids) {
			Ok(expunged) => {
				let vanished = removed_among(snapshot, &deleted_uids);
				let response = expunge_response(uidonly, &expunged, &vanished);
				Output::text(format!("{response}{tag} OK EXPUNGE completed\r\n"))
			}
			Err(_) => Output::text(format!("{tag} NO [SERVERBUG] EXPUNGE failed\r\n")),
		}
	}
}

/// The UIDs of `candidates` that `snapshot` no longer holds: the messages an
/// expunge removed. A candidate another session undeleted stays and is not
/// among them.
fn removed_among(snapshot: &Snapshot, candidates: &[u32]) -> Vec<u32> {
	let kept: HashSet<u32> = snapshot.messages().map(|message| message.uid).collect();
	candidates
		.iter()
		.copied()
		.filter(|uid| !kept.contains(uid))
		.collect()
}

/// Build the untagged expunge output: per-message `EXPUNGE` lines normally, or
/// a single `VANISHED` with the removed UIDs under UIDONLY (RFC 9586).
fn expunge_response(uidonly: bool, expunged: &[u32], vanished: &[u32]) -> String {
	if uidonly {
		if vanished.is_empty() {
			return String::new();
		}
		return format!("* VANISHED {}\r\n", uid_set(vanished));
	}
	expunged
		.iter()
		.map(|seq| format!("* {seq} EXPUNGE\r\n"))
		.collect()
}

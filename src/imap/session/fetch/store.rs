//! IMAP FETCH and STORE handlers, including CONDSTORE conditional
//! operations (RFC 7162).

use std::collections::HashSet;

use super::super::super::command::SequenceSet;
use super::super::mailbox::{Flag, Snapshot, render_flags};
use super::super::mailboxes::select::flags_line_for;
use super::super::state::State;
use super::super::{Output, Session, StoreMode};
use crate::imap::snapshot::{FLAG_SYNC_EACH_MAX, FlagUpdate};

/// The flag set a STORE in `mode` with `flags` leaves on a message that
/// carries `current`. Keywords match without regard to case, and the
/// result holds each flag once.
fn next_flags(mode: StoreMode, current: &[Flag], flags: &[Flag]) -> Vec<Flag> {
	let mut next: Vec<Flag> = match mode {
		StoreMode::Set => flags.to_vec(),
		StoreMode::Add => current.iter().chain(flags).cloned().collect(),
		StoreMode::Remove => current
			.iter()
			.filter(|flag| !super::super::mailbox::flag_set_contains(flags, flag))
			.cloned()
			.collect(),
	};
	super::super::mailbox::dedup_flags(&mut next);
	next
}

/// Every user keyword currently attached to any message in `snapshot`,
/// deduplicated case-insensitively. Used to detect when STORE newly
/// places a keyword on a message so the response can advertise it via
/// an updated FLAGS line (RFC 9051 7.3.5) before the FETCH that
/// mentions the keyword.
pub(in crate::imap::session) fn collect_mailbox_keywords(snapshot: &Snapshot) -> Vec<String> {
	unique_keywords(
		snapshot
			.messages()
			.flat_map(|message| message.flags.iter())
			.filter_map(|flag| match flag {
				Flag::Keyword(keyword) => Some(keyword.as_str()),
				_ => None,
			}),
	)
}

/// `names` without repeats, ignoring case, in the order and spelling each
/// was first seen. A mailbox can hold as many distinct keywords as its
/// messages carry between them, so membership is looked up in a set.
pub(in crate::imap::session) fn unique_keywords<'a>(
	names: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
	let mut seen = HashSet::new();
	names
		.into_iter()
		.filter(|name| seen.insert(name.to_ascii_lowercase()))
		.map(str::to_string)
		.collect()
}

/// The keywords of `after` that `before` lacks, ignoring case.
pub(in crate::imap::session) fn added_keywords(before: &[String], after: &[String]) -> Vec<String> {
	let known: HashSet<String> = before
		.iter()
		.map(|name| name.to_ascii_lowercase())
		.collect();
	after
		.iter()
		.filter(|name| !known.contains(&name.to_ascii_lowercase()))
		.cloned()
		.collect()
}

#[cfg(test)]
mod tests;

impl Session {
	// CONDSTORE adds the seventh data argument; a params struct would not read
	// any clearer than the flat command shape here.
	#[allow(clippy::too_many_arguments)]
	pub(in crate::imap::session) fn store(
		&mut self,
		tag: &str,
		sequence: &SequenceSet,
		mode: StoreMode,
		flag_tokens: &[String],
		silent: bool,
		uid: bool,
		unchanged_since: Option<u64>,
	) -> Output {
		let uidonly = self.uidonly;
		let condstore = self.condstore;
		// Capture the SEARCHRES `$` set before the mutable borrow of
		// `self.state`. The set is keyed by UID (§5182 §2.1); the resolver
		// turns it into the kind of values the loop expects (UIDs for UID
		// commands, current seqnos for non-UID commands), and the snapshot
		// it works against is the one this command will act on.
		let saved_search = self.saved_search.clone();
		// Cloned before `self.state` is borrowed mutably below.
		let training = self.training.clone();
		let State::Selected {
			snapshot,
			read_only,
			account,
			..
		} = &mut self.state
		else {
			return Output::text(format!("{tag} BAD no mailbox selected\r\n"));
		};
		let account = account.clone();
		if *read_only {
			return Output::text(format!("{tag} NO [CANNOT] mailbox is read-only\r\n"));
		}
		// Resolve the SEARCHRES `$` placeholder against this snapshot. The
		// saved set is always keyed by UID; for UID commands the UIDs are
		// matched directly, for non-UID commands they are mapped through
		// the snapshot to current sequence numbers (expunged messages
		// drop out automatically per RFC 5182 §2.1).
		let saved = match saved_search.as_ref() {
			Some(saved) if saved.are_uids == uid => {
				if uid {
					saved.uids.clone()
				} else {
					SequenceSet::saved_sequence_numbers(
						&saved.uids,
						snapshot.messages().map(|message| message.uid),
					)
				}
			}
			_ => Vec::new(),
		};

		let mut flags = Vec::with_capacity(flag_tokens.len());
		for token in flag_tokens {
			match Flag::parse(token) {
				Some(flag) => flags.push(flag),
				None => return Output::text(format!("{tag} BAD [CLIENTBUG] unsupported flag\r\n")),
			}
		}
		super::super::mailbox::dedup_flags(&mut flags);
		// Per-message keyword cap, checked before any message is touched.
		// A FLAGS list over the cap is refused whatever the mailbox holds.
		if matches!(mode, StoreMode::Set) && super::super::mailbox::count_keywords(&flags).is_none()
		{
			return Output::text(format!(
				"{tag} BAD [LIMIT] too many keywords (max {})\r\n",
				super::super::super::keyword::MAX_KEYWORDS_PER_MESSAGE
			));
		}

		let total = snapshot.max_identifier(false);
		let maximum = snapshot.max_identifier(uid);
		// RFC 9051 7.3.5: any keyword a STORE places on a message for the
		// first time in this mailbox must appear in an untagged FLAGS
		// response before the FETCH that mentions it. Dovecot's imaptest
		// tracks the keyword set the client last heard about and treats
		// any FETCH that introduces a keyword the FLAGS list hasn't
		// advertised as a state error. Sampling the keyword set before
		// the loop lets the comparison stay cheap (a single pass over the
		// messages) and gives a deterministic answer when many messages
		// gain the same new keyword. It is sampled before the flags are
		// re-read below, so a keyword another session added counts as new.
		let pre_keywords = collect_mailbox_keywords(snapshot);
		// +FLAGS and -FLAGS apply to the flags on disk, not to this
		// session's copy: another session may have changed them since,
		// and starting from the copy would undo its change. A message
		// another session expunged is left alone.
		let mut gone = Vec::new();
		for sequence_number in 1..=total {
			let Some(message) = snapshot.by_sequence(sequence_number) else {
				continue;
			};
			let selector = if uid { message.uid } else { sequence_number };
			if sequence.contains(selector, maximum, &saved)
				&& !snapshot.reload_flags(sequence_number)
			{
				gone.push(sequence_number);
			}
		}
		// +FLAGS overshoots only through what a message already carries,
		// so every selected message is checked first: either all of them
		// take the new keywords or none is changed.
		if matches!(mode, StoreMode::Add) {
			for sequence_number in 1..=total {
				let Some(message) = snapshot.by_sequence(sequence_number) else {
					continue;
				};
				let selector = if uid { message.uid } else { sequence_number };
				if sequence.contains(selector, maximum, &saved)
					&& !gone.contains(&sequence_number)
					&& super::super::mailbox::count_keywords(&next_flags(
						mode,
						&message.flags,
						&flags,
					))
					.is_none()
				{
					return Output::text(format!(
						"{tag} NO [LIMIT] too many keywords on a message (max {})\r\n",
						super::super::super::keyword::MAX_KEYWORDS_PER_MESSAGE
					));
				}
			}
		}
		// A command over more than FLAG_SYNC_EACH_MAX messages stages the flag
		// sidecars of all of them and syncs the mailbox once.
		let selected = (1..=total)
			.filter(|&number| {
				snapshot.by_sequence(number).is_some_and(|message| {
					sequence.contains(if uid { message.uid } else { number }, maximum, &saved)
				})
			})
			.count();
		if selected > FLAG_SYNC_EACH_MAX && snapshot.begin_flag_batch().is_err() {
			return Output::text(format!("{tag} NO [SERVERBUG] cannot store flags\r\n"));
		}
		// Set when a change fails: the loop stops, and the batch is still closed.
		let mut failed = false;
		let mut response = String::new();
		let mut modified: Vec<u32> = Vec::new();
		// One STORE teaches at most one command's worth of lessons.
		let mut lessons = training
			.as_ref()
			.map(crate::antispam::training_queue::TrainingQueue::command_budget)
			.unwrap_or_default();
		for sequence_number in 1..=total {
			if gone.contains(&sequence_number) {
				continue;
			}
			let Some(message) = snapshot.by_sequence(sequence_number) else {
				continue;
			};
			let selector = if uid { message.uid } else { sequence_number };
			if !sequence.contains(selector, maximum, &saved) {
				continue;
			}
			let message_uid = message.uid;
			// The flags before the change, and the file a training job would
			// name. The message itself is not read here.
			let previous_flags = message.flags.clone();
			let Ok(message_path) = snapshot.message_path(message) else {
				failed = true;
				break;
			};
			// The change applies to the flags on disk under the mailbox lock, so
			// a flag another session set since the reload above is kept. The
			// UNCHANGEDSINCE test is made under the same lock: a message another
			// session changed meanwhile is not updated and its UID is reported in
			// the MODIFIED response code.
			let stored = match snapshot.update_flags(sequence_number, unchanged_since, |current| {
				next_flags(mode, current, &flags)
			}) {
				Ok(FlagUpdate::Stored { .. }) => {
					let Some(updated) = snapshot.by_sequence(sequence_number) else {
						continue;
					};
					updated.flags.clone()
				}
				Ok(FlagUpdate::Modified) => {
					modified.push(message_uid);
					continue;
				}
				Err(_) => {
					failed = true;
					break;
				}
			};
			// A `$Junk` / `$NotJunk` change queues a training job. The
			// queue never waits and a full one drops the job, so the
			// STORE reply does not depend on it.
			if let Some(queue) = &training {
				super::super::super::junk_trainer::enqueue_junk_transition_within(
					queue,
					&account,
					&previous_flags,
					&stored,
					message_path,
					&mut lessons,
				);
			}
			let stored_render = render_flags(&stored);
			if !silent {
				// CONDSTORE: a conditional STORE reports the new mod-sequence.
				let modseq = snapshot.by_sequence(sequence_number).map(|m| m.modseq);
				// Once CONDSTORE is enabled every untagged FETCH carries
				// MODSEQ, and UID too (RFC 7162 §3.1).
				let modseq = match (unchanged_since.is_some() || condstore, modseq) {
					(true, Some(value)) => format!("MODSEQ ({value}) "),
					_ => String::new(),
				};
				if uidonly {
					// UIDONLY: the UID leads the UIDFETCH response, not a data item.
					response.push_str(&format!(
						"* UIDFETCH {message_uid} ({modseq}FLAGS {stored_render})\r\n"
					));
				} else {
					let uid_part = if uid || condstore {
						format!("UID {message_uid} ")
					} else {
						String::new()
					};
					response.push_str(&format!(
						"* {sequence_number} FETCH ({uid_part}{modseq}FLAGS {stored_render})\r\n"
					));
				}
			}
		}
		// The batch is closed on every way out of the loop: its sidecars are
		// renamed into place, or the command fails.
		// The batch's sync is disk work: it hands the runtime worker over, as
		// COPY's sync does.
		let closed = crate::util::blocking::may_block(|| snapshot.end_flag_batch());
		if failed || closed.is_err() {
			return Output::text(format!("{tag} NO [SERVERBUG] cannot store flags\r\n"));
		}
		// Compare the keyword set after `store_flags` against the
		// pre-loop snapshot. Only the genuinely new keywords need
		// advertising: STORE -FLAGS on the last message carrying a
		// keyword leaves the mailbox keyword set unchanged, and
		// emitting a redundant FLAGS line in that case would just be
		// more bytes on the wire.
		let post_keywords = collect_mailbox_keywords(snapshot);
		let newly_added = added_keywords(&pre_keywords, &post_keywords);
		let prelude = if newly_added.is_empty() {
			String::new()
		} else {
			format!("* {}", flags_line_for(&newly_added))
		};
		response = format!("{prelude}{response}");
		let code = if modified.is_empty() {
			String::new()
		} else {
			format!(
				"[MODIFIED {}] ",
				super::super::commands::codes::uid_set(&modified)
			)
		};
		response.push_str(&format!("{tag} OK {code}STORE completed\r\n"));
		Output::text(response)
	}
}

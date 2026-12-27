//! IMAP COPY and MOVE command handlers (RFC 9051 §6.4.7, RFC 6851).

use super::super::super::command::SequenceSet;
use super::super::mailbox;
use super::super::state::State;
use super::super::{Output, Session};
use super::codes::copyuid_code;
use crate::imap::internal_date::InternalDate;
use crate::util::blocking::may_block;

impl Session {
	pub(in crate::imap::session) fn copy(
		&mut self,
		tag: &str,
		sequence: &SequenceSet,
		target: &str,
		uid: bool,
		remove_source: bool,
	) -> Output {
		// The copies are written and synced, and the sources removed, while the
		// account's admission lock and the disk wait: that runs where the runtime
		// can hand its worker over.
		crate::util::blocking::may_block(|| {
			self.copy_now(tag, sequence, target, uid, remove_source)
		})
	}

	/// The body of [`Self::copy`], run where a wait is allowed.
	fn copy_now(
		&mut self,
		tag: &str,
		sequence: &SequenceSet,
		target: &str,
		uid: bool,
		remove_source: bool,
	) -> Output {
		let uidonly = self.uidonly;
		let data_dir = self.data_dir.clone();
		let crypto = self.crypto.clone();
		// Capture the SEARCHRES `$` set before the mutable borrow of
		// `self.state`. The saved set is always keyed by UID; for UID
		// commands the values are matched directly, and for non-UID
		// commands they are resolved through the snapshot to current
		// sequence numbers (expunged entries drop out, per RFC 5182 §2.1).
		let saved_search = self.saved_search.clone();
		// Cloned before `self.state` is borrowed mutably below.
		let training = self.training.clone();
		let quota = self.effective_quota();
		let State::Selected {
			account,
			snapshot,
			read_only,
			mailbox: source_mailbox,
			..
		} = &mut self.state
		else {
			return Output::text(format!("{tag} BAD no mailbox selected\r\n"));
		};
		if remove_source && *read_only {
			return Output::text(format!("{tag} NO [CANNOT] mailbox is read-only\r\n"));
		}
		let account = account.clone();
		let source_mailbox = source_mailbox.clone();
		if !mailbox::exists(&data_dir, &account, target) {
			return Output::text(format!("{tag} NO [TRYCREATE] no such mailbox\r\n"));
		}
		// Resolve the SEARCHRES `$` placeholder against this snapshot. The
		// saved set is always keyed by UID; mapping through the snapshot
		// drops expunged entries and produces the kind of values the loop
		// expects (UIDs for UID commands, seqnos for non-UID commands).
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

		let total = snapshot.max_identifier(false);
		let maximum = snapshot.max_identifier(uid);
		let mut matched = Vec::new();
		let mut source_uids = Vec::new();
		for sequence_number in 1..=total {
			let Some(message) = snapshot.by_sequence(sequence_number) else {
				continue;
			};
			let selector = if uid { message.uid } else { sequence_number };
			if sequence.contains(selector, maximum, &saved) {
				matched.push(sequence_number);
				source_uids.push(message.uid);
			}
		}

		// The quota check and the writes are one step under the account's
		// admission lock, the one APPEND and delivery take: parallel
		// commands of one account share a single admission. A MOVE leaves
		// the account as large as it found it, so it is not measured
		// against the quota, but it holds the lock all the same.
		// The wait for that lock and the work under it hand the runtime worker
		// over.
		let section = may_block(
			|| -> Result<(String, Vec<uuid::Uuid>, String, bool), String> {
				let lock = crate::smtp::quota::delivery_lock_for(&data_dir, &account);
				let _admission = lock.lock().unwrap_or_else(|e| e.into_inner());
				if let Some(limit) = quota.filter(|_| !remove_source) {
					let size: u64 = matched
						.iter()
						.filter_map(|sequence_number| snapshot.by_sequence(*sequence_number))
						.map(|message| message.size)
						.sum();
					let reserved = crate::smtp::quota::reserved_bytes(&data_dir, &account);
					let usage = mailbox::account_usage(&data_dir, &account, &crypto);
					if usage.saturating_add(reserved).saturating_add(size) > limit {
						return Err(format!("{tag} NO [OVERQUOTA] storage quota exceeded\r\n"));
					}
				}

				// Copy all before removing any: a failed copy must not lose mail,
				// and the copies already written are taken back, so a copy that
				// stops half way leaves nothing in the destination.
				let mut dest_ids = Vec::new();
				for sequence_number in &matched {
					let Some(message) = snapshot.by_sequence(*sequence_number) else {
						mailbox::remove_appended(&data_dir, &account, target, &dest_ids, &crypto);
						return Err(format!("{tag} NO [UNAVAILABLE] message vanished\r\n"));
					};
					let data = match snapshot.read(message) {
						Ok(data) => data,
						Err(_) => {
							mailbox::remove_appended(
								&data_dir, &account, target, &dest_ids, &crypto,
							);
							return Err(format!("{tag} NO [SERVERBUG] message unavailable\r\n"));
						}
					};
					// RFC 9051 §6.4.7: the copy keeps the source's INTERNALDATE.
					let date = InternalDate {
						time: message.internal_date,
						zone: message.internal_zone,
					};
					let how = mailbox::Arrival {
						date: Some(date),
						filing: mailbox::Filing::CopyOf(message.id()),
					};
					let copied = mailbox::append_filed_unsynced(
						&data_dir,
						&account,
						target,
						&message.flags,
						how,
						&data,
						&crypto,
					);
					match copied {
						Ok((id, _)) => dest_ids.push(id),
						Err(_) => {
							mailbox::remove_appended(
								&data_dir, &account, target, &dest_ids, &crypto,
							);
							return Err(format!("{tag} NO [SERVERBUG] copy failed\r\n"));
						}
					}
				}

				// The copies are durable before anything is removed. One directory sync
				// covers the whole command; a copy that cannot be synced is taken back.
				// The sync walks the directories up to the data directory and runs under
				// the admission lock, which is kept until the sources are removed: the
				// quota check and the copies stay one step. An APPEND syncs once, as it
				// stores one message.
				if !dest_ids.is_empty()
					&& mailbox::sync_mailbox(&data_dir, &account, target).is_err()
				{
					mailbox::remove_appended(&data_dir, &account, target, &dest_ids, &crypto);
					return Err(format!("{tag} NO [SERVERBUG] copy failed\r\n"));
				}

				// A MOVE removes the sources one by one; a source that could not be
				// removed keeps its message, and its copy is taken back, so a retry
				// copies it once. The COPYUID and the expunges cover what moved.
				let (removed, removal) = if remove_source {
					let (removed, removal) = snapshot.remove_uids_unarchived_partial(&source_uids);
					(removed, removal.is_err())
				} else {
					(Vec::new(), false)
				};
				let removed_uids: Vec<u32> = if remove_source {
					removed.iter().map(|(_, uid)| *uid).collect()
				} else {
					source_uids.clone()
				};
				let mut moved_sources = Vec::new();
				let mut moved_dests = Vec::new();
				let mut unmoved_dests = Vec::new();
				for (source, dest) in source_uids.iter().zip(dest_ids.iter()) {
					if removed_uids.contains(source) {
						moved_sources.push(*source);
						moved_dests.push(*dest);
					} else {
						unmoved_dests.push(*dest);
					}
				}
				if !unmoved_dests.is_empty() {
					mailbox::remove_appended(&data_dir, &account, target, &unmoved_dests, &crypto);
				}

				// UIDPLUS: the source and destination UID sets of the messages that
				// moved (RFC 4315).
				let copyuid = copyuid_code(
					&data_dir,
					&account,
					target,
					&moved_sources,
					&moved_dests,
					&crypto,
				);

				let mut response = String::new();
				if remove_source {
					// RFC 6851 §4.3: MOVE reports COPYUID in an untagged OK before
					// the expunges, since by the tagged reply the source UIDs are
					// gone.
					if !copyuid.is_empty() {
						response.push_str(&format!("* OK {copyuid}moved\r\n"));
					}
					// Each sequence number is valid when its EXPUNGE is sent.
					if !uidonly {
						for (sequence_number, _) in &removed {
							response.push_str(&format!("* {sequence_number} EXPUNGE\r\n"));
						}
					}
					// UIDONLY: report removals as a single VANISHED with UIDs.
					if uidonly && !removed_uids.is_empty() {
						response.push_str(&format!(
							"* VANISHED {}\r\n",
							super::codes::uid_set(&removed_uids)
						));
					}
				}
				Ok((response, moved_dests, copyuid, removal))
			},
		);
		let (mut response, dest_ids, copyuid, removal_failed) = match section {
			Ok(done) => done,
			Err(reply) => return Output::text(reply),
		};
		// A message that goes into Junk, or a move out of it, teaches the
		// account corpus. The queue never waits, so the reply does not
		// depend on it.
		if let Some(queue) = &training
			&& let Some(signal) = super::super::super::junk_moves::move_signal_for(
				&crate::imap::special_use::Roles::load(&data_dir, &account),
				&source_mailbox,
				target,
				remove_source,
			)
			&& let Some(dir) = mailbox::mailbox_dir(&data_dir, &account, target)
		{
			super::super::super::junk_moves::enqueue_move(
				queue,
				&account,
				signal,
				&dir,
				&dest_ids,
				&mut queue.command_budget(),
			);
		}
		// A copy into the selected mailbox, or a change another session
		// made meanwhile, reaches the client before the tagged reply.
		response.push_str(&self.sync_selected(true));
		let (code, verb) = if remove_source {
			("", "MOVE")
		} else {
			(copyuid.as_str(), "COPY")
		};
		if removal_failed {
			response.push_str(&format!("{tag} NO [SERVERBUG] move failed\r\n"));
		} else {
			response.push_str(&format!("{tag} OK {code}{verb} completed\r\n"));
		}
		Output::text(response)
	}
}

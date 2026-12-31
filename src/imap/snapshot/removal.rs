//! Removing messages from a snapshot: the expunge, the removals by UID and
//! the files they take away, with the QRESYNC record of each removal.

use super::super::changelog::{Change, Op};
use super::super::mailbox::Snapshot;
use crate::util::path_component::{MessageExt, message_file};
use std::collections::HashSet;

impl Snapshot {
	/// Remove one message (file + sidecar) by sequence number.
	pub fn remove_at(&mut self, sequence: u32) -> std::io::Result<()> {
		let index = usize::try_from(sequence)
			.ok()
			.and_then(|s| s.checked_sub(1))
			.filter(|index| *index < self.messages.len())
			.ok_or_else(|| std::io::Error::other("no such message"))?;
		let uid = self.messages[index].uid;
		let (taken, result) = self.take_where(true, |message| message.uid == uid);
		if !taken.is_empty() {
			super::super::vanished::record_advancing(
				self.account_root.data_dir(),
				&self.account_dir,
				&[uid],
			);
		}
		result
	}

	/// Remove every `\Deleted` message. Returns the expunged sequence numbers
	/// in emission order (each valid at the moment it is sent).
	pub fn expunge(&mut self) -> std::io::Result<Vec<u32>> {
		self.expunge_where(|_| true)
	}

	/// Expunge only `\Deleted` messages whose UID is in `uids` (UID EXPUNGE,
	/// RFC 4315).
	pub fn expunge_uids(&mut self, uids: &[u32]) -> std::io::Result<Vec<u32>> {
		let uids: HashSet<u32> = uids.iter().copied().collect();
		self.expunge_where(|uid| uids.contains(&uid))
	}

	/// Remove the messages whose UID is in `uids`, regardless of the
	/// `\Deleted` flag, as an expunge: when retention is set the files are
	/// archived. Used by POP3 `DELE` and by the retention sweep. Returns the
	/// sequence numbers that were removed, in increasing order.
	pub fn remove_uids(&mut self, uids: &[u32]) -> std::io::Result<Vec<u32>> {
		self.take_uids(uids, true)
	}

	/// Remove the source messages of a MOVE, the message a REPLACE (RFC 8508)
	/// takes over, or a copy a failed write takes back, by UID, without
	/// archiving them: the mail is in its new mailbox already, or the replacement
	/// is, so the files are deleted even when retention is set. Returns the
	/// sequence numbers that were removed, in increasing order.
	pub fn remove_uids_unarchived(&mut self, uids: &[u32]) -> std::io::Result<Vec<u32>> {
		self.take_uids(uids, false)
	}

	/// [`Self::remove_uids_unarchived`] that keeps what it removed when a file
	/// cannot be removed: the `(sequence, uid)` pairs of the messages that
	/// went, in increasing sequence order, and the failure, if any.
	pub fn remove_uids_unarchived_partial(
		&mut self,
		uids: &[u32],
	) -> (Vec<(u32, u32)>, std::io::Result<()>) {
		self.take_uids_partial(uids, false)
	}

	/// The removal behind [`Self::remove_uids`] and
	/// [`Self::remove_uids_unarchived`].
	fn take_uids(&mut self, uids: &[u32], archive: bool) -> std::io::Result<Vec<u32>> {
		let (removed, result) = self.take_uids_partial(uids, archive);
		result?;
		Ok(removed.into_iter().map(|(sequence, _)| sequence).collect())
	}

	/// One pass over the snapshot, then one QRESYNC record for the UIDs that
	/// were removed. A file that cannot be removed fails the call; the other
	/// messages named are removed and recorded all the same.
	fn take_uids_partial(
		&mut self,
		uids: &[u32],
		archive: bool,
	) -> (Vec<(u32, u32)>, std::io::Result<()>) {
		let wanted: HashSet<u32> = uids.iter().copied().collect();
		let (removed, result) = self.take_where(archive, |message| wanted.contains(&message.uid));
		let gone: Vec<u32> = removed.iter().map(|(_, uid)| *uid).collect();
		super::super::vanished::record_advancing(
			self.account_root.data_dir(),
			&self.account_dir,
			&gone,
		);
		(removed, result)
	}

	/// Expunge every `\Deleted` message whose UID passes `keep`, logging the
	/// vanished UIDs for QRESYNC. A message whose file cannot be removed stays
	/// in the mailbox and is not announced; the others are announced as usual,
	/// so the client's view matches the one on disk.
	fn expunge_where(&mut self, keep: impl Fn(u32) -> bool) -> std::io::Result<Vec<u32>> {
		let candidate = |message: &super::super::mailbox::MessageRef| {
			message
				.flags
				.contains(&super::super::mailbox::Flag::Deleted)
				&& keep(message.uid)
		};
		// Which candidates the disk still flags \Deleted is decided under the
		// mailbox lock: another session may have cleared \Deleted since this
		// snapshot read it, and that message must stay. A message that stays
		// keeps the flags this snapshot holds, which are the ones the client
		// was told, so the next refresh reports the change. The lock is released
		// before the expunge is logged, which takes it. An expunge with no
		// candidate takes no lock: CLOSE runs one on every mailbox.
		let mut failure = None;
		let removed = if self.messages.iter().any(&candidate) {
			let _guard =
				super::super::modseq::lock(self.account_root.data_dir(), &self.account_dir)?;
			let doomed = self.deleted_on_disk(candidate)?;
			let (removed, result) = self.take_where(true, |message| doomed.contains(&message.uid));
			failure = result.err();
			removed
		} else {
			Vec::new()
		};
		let vanished: Vec<u32> = removed.iter().map(|(_, uid)| *uid).collect();
		super::super::vanished::record_advancing(
			self.account_root.data_dir(),
			&self.account_dir,
			&vanished,
		);
		// The messages that went are recorded above; the one that stays is
		// not announced, and the command answers NO.
		if let Some(error) = failure {
			tracing::error!(%error, "could not remove an expunged message; it stays in the mailbox");
			return Err(error);
		}
		Ok(removed.into_iter().map(|(sequence, _)| sequence).collect())
	}

	/// The UIDs of the messages `candidate` selects that the disk flags
	/// \Deleted. A message whose file is gone is judged by the flags this
	/// snapshot holds, as it was before the disk was consulted. A message whose
	/// sidecar cannot be read is not among them, so it stays and the others
	/// are still judged. The caller holds the mailbox lock.
	fn deleted_on_disk(
		&self,
		candidate: impl Fn(&super::super::mailbox::MessageRef) -> bool,
	) -> std::io::Result<HashSet<u32>> {
		let data_dir = self.account_root.data_dir();
		let mut deleted = HashSet::new();
		for message in &self.messages {
			if !candidate(message) {
				continue;
			}
			let on_disk = message_file(&self.account_dir, message.id, MessageExt::Eml)
				.is_ok_and(|path| path.exists());
			let flags = if on_disk {
				match super::super::flags::read_flags_checked(
					data_dir,
					&self.account_dir,
					message.id,
				) {
					Ok(flags) => flags,
					Err(error) => {
						tracing::warn!(%error, "could not read the flags of a message; it is not expunged");
						Vec::new()
					}
				}
			} else {
				message.flags.clone()
			};
			if flags.contains(&super::super::mailbox::Flag::Deleted) {
				deleted.insert(message.uid);
			}
		}
		Ok(deleted)
	}

	/// Take every message `doomed` selects out of the snapshot in a single
	/// pass, removing its files, and return `(sequence, uid)` for each. The
	/// sequence is the one valid when that removal is announced: removing an
	/// earlier message has already renumbered the ones after it. `archive`
	/// says whether the files may go to the retention archive.
	///
	/// A selected message whose files cannot be removed stays in the snapshot
	/// and is not returned; the first such error is returned with the rest.
	fn take_where(
		&mut self,
		archive: bool,
		mut doomed: impl FnMut(&super::super::mailbox::MessageRef) -> bool,
	) -> (Vec<(u32, u32)>, std::io::Result<()>) {
		let mut messages = std::mem::take(&mut self.messages);
		let mut taken = Vec::new();
		let mut changes = Vec::new();
		let mut gone = Vec::new();
		let mut failure = None;
		let mut position = 0usize;
		messages.retain(|message| {
			let index = position;
			position += 1;
			if !doomed(message) {
				return true;
			}
			match self.remove_files(message.id, archive) {
				Ok(removed) => {
					let sequence = u32::try_from(index + 1 - taken.len()).unwrap_or(u32::MAX);
					taken.push((sequence, message.uid));
					// Whoever removed the file has logged it, so two sessions
					// that remove one message destroy it once.
					if removed {
						changes.push(Change::email(Op::Destroyed, message.id));
						gone.push(message.id);
					}
					false
				}
				Err(error) => {
					if failure.is_none() {
						failure = Some(error);
					}
					true
				}
			}
		});
		self.messages = messages;
		if !changes.is_empty() {
			changes.push(Change::mailbox(Op::Updated, &self.mailbox));
			super::super::changelog::note(self.account_root.as_path(), &changes);
		}
		// The search index drops what is gone. A copy or a move gives the message
		// a new id, so no removed id is one that stays.
		for id in gone {
			crate::search::queue::remove_for_account(
				self.account_root.data_dir(),
				self.account_root.name(),
				id,
			);
		}
		(taken, failure.map_or(Ok(()), Err))
	}

	/// Remove a message's `.eml` and its sidecars, through the archive removal:
	/// under retention the files are archived when `archive` is set, and an
	/// unarchived removal (a MOVE, a REPLACE) deletes them at once. Returns
	/// `false` when the message file was gone already.
	fn remove_files(&self, id: uuid::Uuid, archive: bool) -> std::io::Result<bool> {
		let retention_days = if archive { self.retention_days } else { 0 };
		super::super::archive::remove_message(
			&self.account_root,
			&self.account_dir,
			&self.mailbox,
			id,
			retention_days,
			self.now,
		)
	}
}

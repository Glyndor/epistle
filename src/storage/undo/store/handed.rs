//! `handed/`: a claimed submission whose hand-on is done but for the queueing
//! of its remote entry, and what the next start finds there and in
//! `inflight/`.

use std::fs;

use uuid::Uuid;

use super::{Dir, Held, Pending, UndoStore, sync_dir};

impl UndoStore {
	/// Move the claim of `held` from `inflight/` to `handed/`, durably. From
	/// then on the submission is never released from the start again: only
	/// its staged queue entry is published, and the release recorded.
	pub fn hand_over(&self, held: &Held) -> std::io::Result<()> {
		let _guard = self.lock()?;
		let Some(at) = self.epoch_in(Dir::Inflight, held.id)? else {
			return Err(std::io::Error::new(
				std::io::ErrorKind::NotFound,
				"the claimed submission is gone",
			));
		};
		// Made at its first use, by the user the server runs as: a store is
		// opened before the privileges are dropped.
		// Checked like the other folders on every hand-on: a link in its place
		// is refused, not followed.
		let handed = self.dir(Dir::Handed);
		crate::storage::create_private_dir(&self.data_dir, &handed)?;
		sync_dir(&self.root)?;
		fs::rename(
			self.file(Dir::Inflight, at, held.id)?,
			self.file(Dir::Handed, at, held.id)?,
		)?;
		sync_dir(&self.dir(Dir::Inflight))?;
		sync_dir(&handed)
	}

	/// The submissions in `handed/`, the oldest first. One that cannot be
	/// read is logged and left there.
	pub fn handed(&self) -> std::io::Result<Vec<Held>> {
		let mut found = Vec::new();
		for (at, id) in self.names(Dir::Handed)? {
			match self.load_in(Dir::Handed, at, id) {
				Ok(held) => found.push(held),
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				Err(error) => {
					tracing::warn!(%id, %error, "a handed-on submission cannot be read");
				}
			}
		}
		Ok(found)
	}

	/// The ids of the submissions in `inflight/` and `handed/`.
	pub fn claimed_ids(&self) -> std::io::Result<Vec<Uuid>> {
		Ok(self
			.names(Dir::Inflight)?
			.into_iter()
			.chain(self.names(Dir::Handed)?)
			.map(|(_, id)| id)
			.collect())
	}

	/// Put every submission in `inflight/` back to `pending/` and return
	/// them. Run when the releaser starts: what a process that died had
	/// claimed is released again from the start, which stores no second local
	/// copy and replaces the staged queue entry. What it had moved to
	/// `handed/` stays there.
	pub fn recover(&self) -> std::io::Result<Vec<Pending>> {
		let _guard = self.lock()?;
		let mut moved = Vec::new();
		for (at, id) in self.names(Dir::Inflight)? {
			fs::rename(
				self.file(Dir::Inflight, at, id)?,
				self.file(Dir::Pending, at, id)?,
			)?;
			moved.push(Pending { id, release_at: at });
		}
		sync_dir(&self.dir(Dir::Pending))?;
		Ok(moved)
	}
}

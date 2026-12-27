//! The two steps of queuing: an entry is staged under `tmp/`, then published
//! into `new/`.
//!
//! An ordinary submission does one right after the other. The entry of a held
//! submission waits between the two until its release is committed, under a
//! name of its own (`<id>.staged.eml`, `<id>.staged.json`): neither the
//! readers of the queue nor the sweeps of `tmp/` take it for an entry.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use uuid::Uuid;

use super::*;

/// The end of the name of a held entry, before its extension.
const HELD_MARK: &str = ".staged";

/// Which staged name an entry has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Staging {
	/// Published at once. One a crash leaves is a leftover of a submission
	/// that was never accepted (see [`super::leftovers`]).
	Transit,
	/// The entry of a held submission, published when its release is
	/// committed. It outlives a crash.
	Held,
}

impl FsSpool {
	/// Where the `ext` file of the staged entry `id` is.
	pub(super) fn staged_file(
		&self,
		staging: Staging,
		id: Uuid,
		ext: MessageExt,
	) -> std::io::Result<PathBuf> {
		let plain = self.entry_file(SpoolDir::Tmp, id, ext)?;
		if staging == Staging::Transit {
			return Ok(plain);
		}
		let suffix = plain
			.extension()
			.and_then(|suffix| suffix.to_str())
			.ok_or_else(|| std::io::Error::other("a spool file has no extension"))?;
		Ok(plain.with_file_name(format!("{id}{HELD_MARK}.{suffix}")))
	}

	/// Rename the staged entry `id` into `new/`, envelope last, syncing the
	/// directory after each rename. A held entry that is not there was
	/// published before, or never staged: nothing is done. Doing it again
	/// after it was cut short finishes it.
	pub(crate) fn publish(&self, staging: Staging, id: Uuid) -> std::io::Result<()> {
		if staging == Staging::Held {
			let envelope = self.staged_file(staging, id, MessageExt::Json)?;
			match fs::symlink_metadata(envelope) {
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
				other => other?,
			};
		}
		for ext in [MessageExt::Eml, MessageExt::Json] {
			let to = self.entry_file(SpoolDir::New, id, ext)?;
			let from = self.staged_file(staging, id, ext)?;
			// The directory is synced whatever the rename said: a run cut short
			// after it may have left the name there unsynced.
			let renamed = fs::rename(from, &to);
			let synced = sync_dir_of(&to);
			match renamed {
				Err(error)
					if staging == Staging::Held && error.kind() == std::io::ErrorKind::NotFound => {}
				other => other?,
			}
			synced?;
		}
		Ok(())
	}

	/// Remove the held staged entry `id`, if there is one.
	pub(crate) fn discard_held(&self, id: Uuid) -> std::io::Result<()> {
		// Envelope first: a message file without an envelope is never published.
		for ext in [MessageExt::Json, MessageExt::Eml] {
			match fs::remove_file(self.staged_file(Staging::Held, id, ext)?) {
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				other => other?,
			}
		}
		Ok(())
	}

	/// Remove the held staged entries no claim accounts for: those not named
	/// in `claimed` and last written at `before` or earlier. Returns how many
	/// entries were removed.
	pub(crate) fn sweep_held(
		&self,
		claimed: &[Uuid],
		before: SystemTime,
	) -> std::io::Result<usize> {
		let dir = self.path_in(Path::new(SpoolDir::Tmp.name()))?;
		let mut orphans = BTreeSet::new();
		for entry in crate::util::fs_walk::rooted::read_dir(&self.data_dir, &dir)? {
			let entry = entry?;
			let Some(id) = entry.file_name().to_str().and_then(held_id) else {
				continue;
			};
			if !claimed.contains(&id) && entry.metadata()?.modified()? <= before {
				orphans.insert(id);
			}
		}
		for id in &orphans {
			self.discard_held(*id)?;
			tracing::warn!(%id, "a staged queue entry with no held submission was removed");
		}
		Ok(orphans.len())
	}
}

/// The id of a held staged file, `<uuid>.staged.eml` or `<uuid>.staged.json`.
fn held_id(name: &str) -> Option<Uuid> {
	let stem = name
		.strip_suffix(".json")
		.or_else(|| name.strip_suffix(".eml"))?;
	Uuid::parse_str(stem.strip_suffix(HELD_MARK)?).ok()
}

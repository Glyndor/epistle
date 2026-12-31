//! Per-account coordination of the segment files: one writer or compactor at a
//! time, in this process and, through a lock file in the index folder, across
//! processes. Inside the process a count also tells a reader whether segments
//! were removed or rewritten while it was reading.

use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::{SearchError, segments};
use crate::storage::lock::{BOUNDED_WAIT, FileLock};
use crate::util::fs_walk::{rooted, rooted_write};

/// The file in the index folder that two processes lock.
pub(super) const LOCK: &str = "segments.lock";

/// The pause between two attempts to take a turn.
const POLL: Duration = Duration::from_millis(10);

#[derive(Default)]
struct State {
	/// A writer or compactor holds the turn.
	busy: bool,
	/// Removals or rewrites in progress.
	changing: u32,
	/// Moves each time a removal or rewrite starts or ends.
	generation: u64,
}

static ACCOUNTS: LazyLock<Mutex<HashMap<PathBuf, State>>> = LazyLock::new(Mutex::default);

fn with<T>(root: &Path, work: impl FnOnce(&mut State) -> T) -> T {
	let mut accounts = ACCOUNTS.lock().unwrap_or_else(PoisonError::into_inner);
	work(accounts.entry(root.to_path_buf()).or_default())
}

/// The turn to write the segments of one account, given back when dropped.
pub(super) struct Turn(PathBuf, Option<FileLock>);

impl Drop for Turn {
	fn drop(&mut self) {
		with(&self.0, |state| state.busy = false);
	}
}

/// Take the turn of `root`, waiting at most [`BOUNDED_WAIT`] for each of the
/// holder in this process and the holder in another. An account without an
/// index folder has no segment to protect from another process.
pub(super) fn take(root: &Path) -> Result<Turn, SearchError> {
	let deadline = Instant::now() + BOUNDED_WAIT;
	loop {
		if with(root, |state| !std::mem::replace(&mut state.busy, true)) {
			let mut turn = Turn(root.to_path_buf(), None);
			let dir = segments::dir(root);
			if dir.is_dir() {
				turn.1 = Some(FileLock::acquire_bounded(&dir.join(LOCK))?);
			}
			return Ok(turn);
		}
		if Instant::now() >= deadline {
			return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
		}
		std::thread::sleep(POLL);
	}
}

/// Says that segments of an account are being removed or rewritten, until
/// dropped.
pub(super) struct Changing(PathBuf);

impl Drop for Changing {
	fn drop(&mut self) {
		with(&self.0, |state| {
			state.changing -= 1;
			state.generation += 1;
		});
	}
}

/// Announce a removal or rewrite of segments of `root`.
pub(super) fn changing(root: &Path) -> Changing {
	with(root, |state| {
		state.changing += 1;
		state.generation += 1;
	});
	Changing(root.to_path_buf())
}

/// The count of `root`, or `None` while its segments are being changed. Equal
/// counts before and after a read mean nothing was removed or rewritten.
pub(super) fn stable(root: &Path) -> Option<u64> {
	with(root, |state| {
		(state.changing == 0).then_some(state.generation)
	})
}

/// The turn of a publication: `None` when the account folder is gone, or the
/// account is turned off or too large. The folder of the account is never created.
pub(super) fn open(root: &Path) -> Result<Option<Turn>, SearchError> {
	if !root.is_dir() {
		return Ok(None);
	}
	let taken = rooted_write::create_dir_all(root, &segments::dir(root))
		.map_err(SearchError::from)
		.and_then(|()| take(root));
	match taken {
		// Removed while this publication waited.
		Err(_) if !root.is_dir() => Ok(None),
		Err(error) => Err(error),
		Ok(_)
			if segments::marker_exists(root, segments::DISABLED)
				|| segments::marker_exists(root, segments::TOO_LARGE) =>
		{
			Ok(None)
		}
		Ok(turn) => Ok(Some(turn)),
	}
}

/// Hold back every publication while the account of `root` is removed. Nothing
/// is created for an account that never had an index.
pub(super) fn retire(root: &Path) -> Option<Turn> {
	if segments::dir(root).is_dir() {
		take(root).ok()
	} else {
		None
	}
}

const MANIFEST: &str = "manifest";

/// The segments an index must hold: its generation and the length each segment
/// had at the last publication.
pub(super) struct Manifest {
	pub(super) epoch: Uuid,
	lengths: Vec<u64>,
}

fn manifest_path(root: &Path) -> PathBuf {
	segments::dir(root).join(MANIFEST)
}

fn parse(text: &str) -> Option<Manifest> {
	let mut lines = text.strip_suffix('\n')?.split('\n');
	let epoch = lines.next()?.strip_prefix("epoch ")?.parse().ok()?;
	let count: usize = lines.next_back()?.strip_prefix("end ")?.parse().ok()?;
	let lengths = lines
		.map(str::parse)
		.collect::<Result<Vec<u64>, _>>()
		.ok()?;
	(lengths.len() == count).then_some(Manifest { epoch, lengths })
}

fn load(root: &Path) -> Result<Option<Manifest>, SearchError> {
	let mut file = match rooted::open(root, manifest_path(root)) {
		Ok(file) => file,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error.into()),
	};
	let mut bytes = Vec::new();
	file.read_to_end(&mut bytes)?;
	let text = String::from_utf8(bytes).map_err(|_| SearchError::Damaged)?;
	parse(&text).map(Some).ok_or(SearchError::Damaged)
}

fn store(root: &Path, epoch: Uuid, lengths: &[u64]) -> Result<(), SearchError> {
	let mut text = format!("epoch {epoch}\n");
	for length in lengths {
		text.push_str(&format!("{length}\n"));
	}
	text.push_str(&format!("end {}\n", lengths.len()));
	rooted_write::write_atomic(root, &manifest_path(root), text.as_bytes())?;
	Ok(())
}

/// The manifest, when the segments on disk are the ones it names: numbered
/// without a gap, none missing and none shorter. `None` for an index with
/// neither. A segment or a tail past what it names is a publication that was
/// interrupted, or is in progress.
pub(super) fn verify(root: &Path) -> Result<Option<Manifest>, SearchError> {
	// The manifest first: segments only grow while a writer appends.
	let manifest = load(root)?;
	let numbers = segments::list(root)?;
	let Some(manifest) = manifest else {
		return if numbers.is_empty() {
			Ok(None)
		} else {
			Err(SearchError::Damaged)
		};
	};
	if !numbers.iter().copied().eq(0..numbers.len() as u32)
		|| numbers.len() < manifest.lengths.len()
	{
		return Err(SearchError::Damaged);
	}
	for (&number, &length) in numbers.iter().zip(&manifest.lengths) {
		if segments::length(root, number)? < length {
			return Err(SearchError::Damaged);
		}
	}
	Ok(Some(manifest))
}

/// [`verify`], asked again with no writer running before it is believed.
pub(super) fn verify_settled(root: &Path) -> Result<Option<Manifest>, SearchError> {
	match verify(root) {
		Err(SearchError::Damaged) => {
			let _turn = take(root)?;
			verify(root)
		}
		other => other,
	}
}

/// Name the segments now on disk. The caller holds the turn.
pub(super) fn record(root: &Path, epoch: Uuid) -> Result<(), SearchError> {
	let lengths = segments::list(root)?
		.into_iter()
		.map(|number| segments::length(root, number))
		.collect::<Result<Vec<_>, _>>()?;
	store(root, epoch, &lengths)
}

/// Begin a new generation with no segment, so a publication prepared before
/// this is refused. The caller holds the turn.
pub(super) fn renew(root: &Path) -> Result<Uuid, SearchError> {
	let epoch = Uuid::new_v4();
	store(root, epoch, &[])?;
	Ok(epoch)
}

/// The generation on disk, starting one when there is none. The caller holds
/// the turn.
pub(super) fn current(root: &Path) -> Result<Uuid, SearchError> {
	match verify(root) {
		Ok(Some(manifest)) => Ok(manifest.epoch),
		Ok(None) => renew(root),
		Err(SearchError::Damaged) => {
			// Nothing is added to segments that are not all there.
			segments::put_marker(root, segments::REBUILD_MARK)?;
			segments::discard(root)?;
			renew(root)
		}
		Err(error) => Err(error),
	}
}

/// The turn of `root` if its index may still be published to and is at
/// generation `epoch`.
pub(super) fn open_at(root: &Path, epoch: Uuid) -> Result<Option<Turn>, SearchError> {
	Ok(open(root)?.filter(|_| is_current(root, epoch)))
}

/// Whether the generation on disk is still `epoch`.
pub(super) fn is_current(root: &Path, epoch: Uuid) -> bool {
	matches!(load(root), Ok(Some(manifest)) if manifest.epoch == epoch)
}

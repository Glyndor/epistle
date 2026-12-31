//! What the checks found, in `<data_dir>/updates.json`: the server that asks
//! once a day, `epistle updates check` and `epistle status` read the same file.

use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{Index, Rejected, Version};

const STATE_FILE: &str = "updates.json";
const LOCK_FILE: &str = ".updates.lock";

/// The most that is read of the state file: an index and a few numbers.
const MAX_STATE: u64 = 1024 * 1024;

/// The state of the update check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct State {
	/// The last index that was taken.
	pub(crate) index: Option<Index>,
	/// When a check last succeeded, in Unix seconds.
	pub(crate) checked_at: Option<u64>,
	/// When a check was last made.
	pub(crate) attempted_at: Option<u64>,
	/// When the checks started to fail; `None` after a success.
	pub(crate) failing_since: Option<u64>,
	/// The minute of the UTC day the server checks at.
	pub(crate) minute: Option<u32>,
	/// Changes after every accepted check, including repeated timestamps.
	pub(crate) success_generation: u64,
}

impl State {
	/// Take `index`, unless it is older than the one already seen. Of two made
	/// in the same second, one with fewer releases is refused, and so is a
	/// different one that nothing tells apart: the one already seen stays. The
	/// list also gets shorter when a release leaves support, so its length
	/// only counts within the same second.
	pub(crate) fn accept(&mut self, index: Index, now: u64) -> Result<(), Rejected> {
		if let Some(seen) = &self.index
			&& (index.published < seen.published
				|| Version::parse(&index.latest) < Version::parse(&seen.latest)
				|| (index.published == seen.published
					&& index.releases.len() < seen.releases.len())
				|| (index.published == seen.published
					&& index.latest == seen.latest
					&& index.releases.len() == seen.releases.len()
					&& index != *seen))
		{
			return Err(Rejected::Replay);
		}
		self.index = Some(index);
		self.checked_at = Some(now);
		self.failing_since = None;
		self.success_generation = self.success_generation.wrapping_add(1);
		Ok(())
	}
}

/// The state under `data_dir`; the empty one before the first check. The read
/// runs off the runtime's worker, so the other tasks on it go on.
pub(crate) fn load(data_dir: &Path) -> io::Result<State> {
	crate::util::blocking::may_block(|| load_within(data_dir))
}

/// [`load`] on the thread that calls it.
fn load_within(data_dir: &Path) -> io::Result<State> {
	let path = data_dir.join(STATE_FILE);
	let file = match crate::util::fs_walk::rooted::open(data_dir, &path) {
		Ok(file) => file,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
		Err(error) => return Err(error),
	};
	let mut bytes = Vec::new();
	file.take(MAX_STATE + 1).read_to_end(&mut bytes)?;
	if bytes.len() as u64 > MAX_STATE {
		return Err(io::Error::new(
			io::ErrorKind::InvalidData,
			format!("{} is larger than {MAX_STATE} bytes", path.display()),
		));
	}
	serde_json::from_slice(&bytes).map_err(|error| {
		crate::storage::unparsable::json_io_error(&path.display().to_string(), &error)
	})
}

/// Read the state, let `change` edit it and write it back when it changed,
/// under the lock of the file. The wait for the lock and the write run off the
/// runtime's worker, so the other tasks on it go on.
pub(crate) fn update<T>(data_dir: &Path, change: impl FnOnce(&mut State) -> T) -> io::Result<T> {
	crate::util::blocking::may_block(|| {
		update_within(data_dir, crate::storage::lock::LOCK_WAIT, change)
	})
}

/// [`update`] with the lock waited for at most `wait`. A lock still held at
/// the deadline is a busy error, and the file is left as it was.
pub(crate) fn update_within<T>(
	data_dir: &Path,
	wait: Duration,
	change: impl FnOnce(&mut State) -> T,
) -> io::Result<T> {
	let _lock = crate::storage::lock::FileLock::acquire_within(&data_dir.join(LOCK_FILE), wait)?;
	let mut state = load_within(data_dir)?;
	let before = state.clone();
	let result = change(&mut state);
	if state != before {
		let bytes = serde_json::to_vec(&state).map_err(io::Error::other)?;
		let path = data_dir.join(STATE_FILE);
		crate::util::fs_walk::rooted_write::write_atomic(data_dir, &path, &bytes)?;
	}
	Ok(result)
}

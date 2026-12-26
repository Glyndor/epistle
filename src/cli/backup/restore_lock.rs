//! The lock of a restore: one restore at a time writes a data directory.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::storage::lock::flock_exclusive_nonblocking;

/// The exclusive `flock` of a data directory, on the directory itself, so
/// nothing is written into the store or its backups for it. The kernel releases
/// it when this value drops or the process dies.
pub(super) struct RestoreLock {
	_directory: File,
}

/// Take the restore lock of `data_dir`, creating the directory when it is not
/// there. `None` when another restore holds it: the call never waits.
pub(super) fn take(data_dir: &Path) -> io::Result<Option<RestoreLock>> {
	std::fs::create_dir_all(data_dir)?;
	let directory = File::open(data_dir)?;
	match flock_exclusive_nonblocking(directory.as_raw_fd()) {
		Ok(()) => Ok(Some(RestoreLock {
			_directory: directory,
		})),
		Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
		Err(error) => Err(error),
	}
}

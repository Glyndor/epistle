//! What one secret file shares with other settings and other runs.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::sealed;
use crate::storage::lock::{Attempt, LOCK_WAIT, attempt_on};

/// A file under any of its names: device and inode.
pub(super) type Id = (u64, u64);

pub(super) fn id(metadata: &fs::Metadata) -> Id {
	(metadata.dev(), metadata.ino())
}

/// The path the setting `file` names, a `${VAR}` in it followed.
fn named(file: &str) -> Option<String> {
	if file.contains("${") {
		sealed::expanded(file).ok()
	} else {
		Some(file.to_string())
	}
}

/// The file the setting `file` names, links followed, when it is there.
pub(super) fn resolved(file: &str) -> Option<PathBuf> {
	named(file).and_then(|file| fs::canonicalize(file).ok())
}

/// The files that a setting `kept` answers for, each with that setting. The
/// database password file wins over the others that name it.
pub(super) fn excluded(
	files: &[(String, String)],
	kept: impl Fn(&str) -> bool,
) -> BTreeMap<Id, String> {
	let mut held = BTreeMap::new();
	for (name, file) in files.iter().filter(|(name, _)| kept(name)) {
		let Some(metadata) = named(file).and_then(|file| fs::metadata(file).ok()) else {
			continue;
		};
		if name == "database.password_file" {
			held.insert(id(&metadata), name.clone());
		} else {
			held.entry(id(&metadata)).or_insert_with(|| name.clone());
		}
	}
	held
}

/// Refuse to write a secret in the clear into the file at `path` when its
/// group or others have any permission on it.
pub(super) fn private(path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
	if metadata.mode() & 0o077 == 0 {
		return Ok(());
	}
	Err(format!(
		"{}: secret file is group/world-accessible; restrict it to 0600 before unsealing",
		path.display()
	))
}

/// [`private`] for every sealed file among `files`, before any is rewritten.
pub(super) fn refuse_readable(files: &[(String, String)]) -> Result<(), String> {
	for (_, file) in files {
		let Some(real) = resolved(file) else {
			continue;
		};
		let Ok(content) = sealed::read_bounded(&real) else {
			continue;
		};
		if sealed::is_sealed(content.trim()) {
			let metadata = fs::metadata(&real)
				.map_err(|error| format!("cannot read {}: {error}", real.display()))?;
			private(&real, &metadata)?;
		}
	}
	Ok(())
}

/// Hold the file at `path` against another run until the returned handle is
/// dropped. The lock is on the file itself, so nothing is added beside it; a
/// run that replaced the file meanwhile is noticed and the new one taken.
pub(super) fn hold(path: &Path) -> io::Result<fs::File> {
	let deadline = Instant::now() + LOCK_WAIT;
	let mut options = fs::OpenOptions::new();
	options.read(true).custom_flags(libc::O_NONBLOCK);
	loop {
		let file = crate::privdrop::identity::open_with(&options, path)?;
		if let Attempt::Held(file) = attempt_on(path, file)? {
			return Ok(file);
		}
		if Instant::now() >= deadline {
			return Err(io::Error::new(
				io::ErrorKind::TimedOut,
				"another run holds the file",
			));
		}
		std::thread::sleep(Duration::from_millis(50));
	}
}

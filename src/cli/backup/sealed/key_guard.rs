//! Who may own, read and write a key file, and what the directory holding it
//! may allow. The checks are made on what was opened. A direct run follows a
//! link and judges the file it leads to. A root run judges the operator's own
//! file before it copies it, with the service account as the trusted owner,
//! and refuses a link before the guard runs, so a refusal comes before
//! anything is copied.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The kind of key file a path is read as, and the rules it has to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyFile {
	/// The private file of `backup keygen`: only its owner may reach it.
	Identity,
	/// The public file of `backup keygen`: whoever can change it chooses who
	/// can read the next archive.
	Recipient,
}

/// Who besides root may own a key file: the uid of a direct run, or the
/// service account of a staged run, where the operator may not know its number.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Trust {
	Operator(u32),
	Account(u32),
}

/// The mode and owner of an entry, as the checks read them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Facts {
	pub(crate) mode: u32,
	pub(crate) uid: u32,
}

impl Facts {
	pub(crate) fn of(meta: &Metadata) -> Self {
		Self {
			mode: meta.mode(),
			uid: meta.uid(),
		}
	}
}

/// The directory that holds a key file, as it resolves, and its facts.
pub(crate) struct Holder {
	dir: PathBuf,
	facts: Facts,
}

impl Holder {
	/// The directory that holds `path`, as the path resolves now.
	pub(crate) fn of_path(path: &Path) -> Result<Self, String> {
		let resolved = std::fs::canonicalize(path)
			.map_err(|error| format!("reading {}: {error}", path.display()))?;
		let dir = resolved
			.parent()
			.map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
		Self::of_dir(dir)
	}

	/// The directory `dir`, which holds the key file being checked.
	pub(crate) fn of_dir(dir: PathBuf) -> Result<Self, String> {
		let meta = std::fs::metadata(&dir)
			.map_err(|error| format!("reading {}: {error}", dir.display()))?;
		Ok(Self {
			dir,
			facts: Facts::of(&meta),
		})
	}
}

/// Refuse a key file that its kind does not allow. `file` is the file itself,
/// `holder` the directory that holds it, and `trust` who may own it besides
/// root.
pub(crate) fn check(
	kind: KeyFile,
	path: &Path,
	file: Facts,
	holder: &Holder,
	trust: Trust,
) -> Result<(), String> {
	match kind {
		KeyFile::Identity => {
			if file.mode & 0o077 != 0 {
				return Err(format!(
					"{} is readable or writable by group or others (mode {:o}); run chmod 600 on it",
					path.display(),
					file.mode & 0o777
				));
			}
			owner(path, file, trust)
		}
		KeyFile::Recipient => {
			if file.mode & 0o022 != 0 {
				return Err(format!(
					"{} is writable by group or others (mode {:o}); run chmod go-w on it",
					path.display(),
					file.mode & 0o777
				));
			}
			owner(path, file, trust)?;
			let mode = holder.facts.mode;
			if mode & 0o022 != 0 && mode & 0o1000 == 0 {
				return Err(format!(
					"{} is in a directory group or others can write, so it can be replaced; run chmod go-w {}",
					path.display(),
					holder.dir.display()
				));
			}
			Ok(())
		}
	}
}

/// Root and the trusted uid are the only owners a key file may have. A staged
/// run names the service account only as a uid, so its advice is to chown to
/// root, which every operator can do.
fn owner(path: &Path, file: Facts, trust: Trust) -> Result<(), String> {
	let (trusted, reason) = match trust {
		Trust::Operator(uid) => (
			uid,
			format!("neither root nor the one running this command; run chown {uid} on it"),
		),
		Trust::Account(uid) => (
			uid,
			format!("neither root nor the service account (uid {uid}); run chown root on it"),
		),
	};
	if file.uid == 0 || file.uid == trusted {
		return Ok(());
	}
	Err(format!(
		"{} is owned by account {}, {reason}",
		path.display(),
		file.uid
	))
}

/// The effective uid of this process: the one a direct run trusts as owner.
pub(crate) fn own_uid() -> u32 {
	// SAFETY: geteuid takes no argument, touches no memory and cannot fail.
	unsafe { libc::geteuid() }
}

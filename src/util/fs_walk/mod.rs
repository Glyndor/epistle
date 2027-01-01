//! Directory walks that exclude links and special files from mail data.
//!
//! Every walk and read is in [`rooted`], every write, lock, rename and removal
//! in [`rooted_write`]: the caller names the trusted root the path lies
//! under, and nothing outside it is reached.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::{DirEntry, FileType, Metadata, ReadDir};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::util::path_containment::is_single_name;

pub(crate) mod rooted;
pub(crate) mod rooted_write;

thread_local! {
	static WARNED: RefCell<Option<HashSet<PathBuf>>> = const { RefCell::new(None) };
}

pub(crate) struct WarningScope(bool);

// Group nested walks so metadata probes and sidecar reads warn once per path.
pub(crate) fn warning_scope() -> WarningScope {
	WarningScope(WARNED.with(|warned| {
		let mut warned = warned.borrow_mut();
		if warned.is_some() {
			false
		} else {
			*warned = Some(HashSet::new());
			true
		}
	}))
}

impl Drop for WarningScope {
	fn drop(&mut self) {
		if self.0 {
			WARNED.with(|warned| *warned.borrow_mut() = None);
		}
	}
}

pub(crate) fn warn_skipped(path: &Path) {
	let repeated = WARNED.with(|warned| {
		warned
			.borrow_mut()
			.as_mut()
			.is_some_and(|seen| !seen.insert(path.to_path_buf()))
	});
	if repeated {
		return;
	}
	let notice = skipped_notice(path);
	if tracing::enabled!(tracing::Level::WARN) {
		tracing::warn!("{notice}");
	} else {
		eprintln!("warning: {notice}");
	}
}

/// The warning text for a skipped path.
fn skipped_notice(path: &Path) -> String {
	format!(
		"skipping non-regular data path {}",
		crate::log_id::path(path)
	)
}

pub(crate) fn allowed(path: &Path, kind: FileType) -> bool {
	if kind.is_file() || kind.is_dir() {
		true
	} else {
		warn_skipped(path);
		false
	}
}

/// Whether `error`, from reading `path`, means that `path` is not there. The
/// walks report a link or a special file as not found too, so a path that
/// exists is refused rather than taken for an absent one.
pub(crate) fn absent(path: &Path, error: &io::Error) -> bool {
	error.kind() == io::ErrorKind::NotFound
		&& std::fs::symlink_metadata(path)
			.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

/// The listing of one directory, skipping links and special files.
pub(crate) struct Entries {
	dir: PathBuf,
	/// The listed folder, kept open. On some targets the standard library
	/// reads an entry's data through the path it was listed under, which is
	/// `/proc/self/fd/N/name` and is valid only while this descriptor is open.
	_listed: Arc<OwnedFd>,
	inner: ReadDir,
	/// The links left out so far, in the order they were met.
	links: Vec<PathBuf>,
}

impl Entries {
	/// Wrap a listing whose entries lie in `dir`, the directory as checked,
	/// taken from the open folder `listed`.
	pub(crate) fn new(dir: PathBuf, listed: Arc<OwnedFd>, inner: ReadDir) -> Self {
		Self {
			dir,
			_listed: listed,
			inner,
			links: Vec::new(),
		}
	}

	/// The links this listing left out. A link is not followed, so what it
	/// points to is not listed. The list is complete once the listing has been
	/// read to its end.
	pub(crate) fn links(&self) -> &[PathBuf] {
		&self.links
	}
}

/// One entry of a listing: a regular file or a directory. Its metadata is
/// read from the listed directory, so it is that directory's entry too.
pub(crate) struct Entry {
	entry: DirEntry,
	path: PathBuf,
	kind: FileType,
	/// The listed folder, held here too, so that `metadata` can read through
	/// the listing path for as long as this entry lives (see [`Entries`]).
	/// `DirEntry::file_type` can fall back to that path as well, which is why
	/// the folder is held before any entry is made.
	_listed: Arc<OwnedFd>,
}

impl Entry {
	pub(crate) fn path(&self) -> PathBuf {
		self.path.clone()
	}

	/// The path the entry was listed under, as the standard library reads it.
	#[cfg(test)]
	pub(crate) fn listed_path(&self) -> PathBuf {
		self.entry.path()
	}

	pub(crate) fn file_name(&self) -> std::ffi::OsString {
		self.entry.file_name()
	}

	pub(crate) fn file_type(&self) -> io::Result<FileType> {
		Ok(self.kind)
	}

	pub(crate) fn metadata(&self) -> io::Result<Metadata> {
		self.entry.metadata()
	}
}

impl Iterator for Entries {
	type Item = io::Result<Entry>;

	fn next(&mut self) -> Option<Self::Item> {
		loop {
			let entry = match self.inner.next()? {
				Ok(entry) => entry,
				Err(error) => return Some(Err(error)),
			};
			let kind = match entry.file_type() {
				Ok(kind) => kind,
				Err(error) => return Some(Err(error)),
			};
			let path = self.dir.join(entry.file_name());
			let plain = entry.file_name().to_str().is_some_and(is_single_name);
			if (kind.is_file() || kind.is_dir()) && plain {
				return Some(Ok(Entry {
					entry,
					path,
					kind,
					_listed: Arc::clone(&self._listed),
				}));
			}
			// A name that is not plain is left out as a link or special file is.
			// The link of a moved account is how its name is kept and is no
			// cause for a warning.
			if kind.is_symlink() {
				self.links.push(path.clone());
				if plain && crate::util::path_component::is_account_link(&path) {
					continue;
				}
			}
			warn_skipped(&path);
		}
	}
}

#[cfg(test)]
mod tests;

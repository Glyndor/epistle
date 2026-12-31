//! The archive a restore reads, copied to a file beside `data_dir` first.
//!
//! A restore reads the archive twice: once to check every member before the
//! database is touched, and once to lay the files down after it. Standard
//! input can be read only once, so the archive is copied to a file of its own
//! beside `data_dir`, which is removed when the restore returns. When that
//! parent cannot be written, as on a data directory that is a mount point, the
//! copy goes into [`STAGING_DIR`] inside `data_dir` instead. A restore that is
//! killed before it returns leaves the copy behind. The copy holds the
//! credentials of the archive, so the operator deletes the `.epistle-restore-*`
//! files in that directory, or in [`STAGING_DIR`], by hand. The backup leaves
//! [`STAGING_DIR`] out of the archive.
//!
//! An encrypted archive is copied as it came and opened each time it is read
//! back, so the copy holds nothing in the clear. Each chunk is authenticated
//! again on the way, so a copy that was changed is refused.

use std::fs::{DirBuilder, File};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use super::gunzip::expansion_limit;
use super::restore_files::create_temp;
use super::sealed::{Identity, Opened, open};
use super::tar_format::Reader;

/// The folder inside `data_dir` that holds the copy of the archive when the
/// parent of `data_dir` cannot be written. The backup does not archive it.
pub(super) const STAGING_DIR: &str = ".epistle-restore-staging";

/// A file of its own that a restore or a backup writes beside `data_dir`, or
/// inside [`STAGING_DIR`] when the parent cannot be written. The file is removed
/// when this is dropped.
pub(super) struct Staged {
	pub(super) path: PathBuf,
	pub(super) len: u64,
	/// The folder inside `data_dir` the file is in, when it is not beside
	/// `data_dir`. It is removed when it is empty again.
	folder: Option<PathBuf>,
}

impl Drop for Staged {
	fn drop(&mut self) {
		let _ = std::fs::remove_file(&self.path);
		if let Some(folder) = &self.folder {
			// Fails, and leaves the folder, when a copy left by a killed restore is in it.
			let _ = std::fs::remove_dir(folder);
		}
	}
}

impl Staged {
	/// A reader over the archive from its first byte, opened with `identity`
	/// when it is encrypted. An archive that records
	/// no size is held to [`expansion_limit`] of its length, and no record may
	/// go past `bound`.
	pub(super) fn reader(
		&self,
		identity: Option<&Identity>,
		bound: u64,
	) -> io::Result<Reader<flate2::bufread::GzDecoder<BufReader<Opened<File>>>>> {
		let file = open(File::open(&self.path)?, identity)?;
		// The bufread decoder reads through this buffer and not one of its own,
		// so what follows the gzip member is still in it once the member ends.
		Ok(Reader::new(
			flate2::bufread::GzDecoder::new(BufReader::new(file)),
			expansion_limit(self.len, bound),
		)
		.bounded(bound))
	}
}

/// Copy `archive` to a new file beside `data_dir`, which is where the restore
/// keeps it while it reads it. A parent of `data_dir` that is missing is
/// created, as the restore creates the directories it lays files into. When the
/// parent cannot be written, the copy goes into [`STAGING_DIR`] inside
/// `data_dir`, which the restore creates with mode `0700`.
pub(super) fn stage(archive: &mut dyn Read, data_dir: &Path) -> io::Result<Staged> {
	let (mut staged, mut file) = scratch(data_dir)?;
	staged.len = io::copy(archive, &mut file)?;
	Ok(staged)
}

/// Create the file of its own a restore or a backup writes beside `data_dir`,
/// with mode `0600`, and return it with the handle it was created with. The
/// file is beside `data_dir` when the parent can be written, and is inside
/// [`STAGING_DIR`] otherwise. The length of the returned value is `0` until the
/// caller sets it.
pub(super) fn scratch(data_dir: &Path) -> io::Result<(Staged, File)> {
	// A relative data directory with one component, such as `data`, has an
	// empty parent: the file then goes to the working directory.
	let parent = match data_dir.parent() {
		Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
		Some(parent) => parent,
		None => {
			return Err(io::Error::other(
				"the data directory has no parent directory to hold the archive while it is read",
			));
		}
	};
	std::fs::create_dir_all(parent)?;
	let (file, path, folder) = match create_temp(parent) {
		Ok((file, path)) => (file, path, None),
		Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
			let (file, path, folder) = staging_file(data_dir)?;
			(file, path, Some(folder))
		}
		Err(error) => return Err(error),
	};
	let staged = Staged {
		path,
		len: 0,
		folder,
	};
	Ok((staged, file))
}

/// Create the file a restore keeps the database dump in: inside [`STAGING_DIR`]
/// of `data_dir`, with mode `0600` and the folder `0700`. The file and the
/// folder are removed when the returned value is dropped, so a restore that
/// fails, or stops on a signal, leaves neither behind.
pub(super) fn scratch_in_staging(data_dir: &Path) -> io::Result<(Staged, File)> {
	std::fs::create_dir_all(data_dir)?;
	let (file, path, folder) = staging_file(data_dir)?;
	let staged = Staged {
		path,
		len: 0,
		folder: Some(folder),
	};
	Ok((staged, file))
}

/// Create a file of mode `0600` inside [`STAGING_DIR`] of `data_dir`, and
/// return it with its path and the folder. The folder is created with mode
/// `0700` when it is missing, alone and never through a link. An entry of that
/// name that is not a real directory, a symbolic link included, is refused, so
/// the file is never written through a link.
pub(super) fn staging_file(data_dir: &Path) -> io::Result<(File, PathBuf, PathBuf)> {
	let folder = data_dir.join(STAGING_DIR);
	let mut created = false;
	match std::fs::symlink_metadata(&folder) {
		Ok(metadata) if metadata.is_dir() => {}
		Ok(_) => {
			return Err(io::Error::other(format!(
				"{} is not a directory, so the archive cannot be staged there; remove it and try again",
				folder.display()
			)));
		}
		Err(error) if error.kind() == io::ErrorKind::NotFound => {
			DirBuilder::new().mode(0o700).create(&folder)?;
			created = true;
		}
		Err(error) => return Err(error),
	}
	match create_temp(&folder) {
		Ok((file, path)) => Ok((file, path, folder)),
		Err(error) => {
			if created {
				let _ = std::fs::remove_dir(&folder);
			}
			Err(error)
		}
	}
}

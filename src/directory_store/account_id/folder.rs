//! The tag `<digest>.account-id` next to a satellite folder named by the digest
//! of an account name (`correspondents/<sha256>`,
//! `suppression/accounts/<sha256>`).
//!
//! The folders keep their names. The tag is a file beside the folder, not
//! inside it, like the lock files of the correspondent store, so that nothing
//! that lists or counts the entries of a folder sees it, and neither does a
//! release that does not know it. It holds the identifier of the account the
//! folder was made for, so that a folder left behind by a previous owner of
//! the name is not read as the property of the account that holds the name
//! now. It is written through a staging file and a rename at `0600`, and never
//! through a link, the first time an account that has an identifier uses a
//! folder that is still empty.
//!
//! A folder whose tag names an identifier other than the one the registry
//! holds for the account is moved, with its tag, to an `orphans` folder next
//! to the store, under a name no account can take, and a new, empty one takes
//! its place. The `orphans` folder is made, and the destination checked,
//! under the data directory: a link that leads out of it is refused and the
//! folder stays where it was.
//!
//! What is not claimed is left as it is. A folder without a tag that holds
//! entries, or an account without an identifier, is read and written by name
//! as before: nothing shows that it belongs to somebody else, and nothing
//! shows that it belongs to the account that holds the name now. A tag that
//! cannot be read, or a registry that cannot be read, is an error and not a
//! reason to take the folder or to give it away: a write stops, and a read
//! sees an empty folder.
//!
//! Every write to a folder, and the removal of the account, takes the lock of
//! the folder first (`lock`), so that deciding whose a folder is, setting it
//! aside and writing into the new one cannot be interleaved with another
//! writer.

use std::fs::{DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::AccountId;
use super::cache;
use super::marker::{self, Marker};
use crate::storage::create_private_dir;
use crate::util::path_containment::{contained, contained_child};

/// What is appended to the name of a folder to name its tag.
const SUFFIX: &str = ".account-id";

/// What is appended to the name of a folder to name its lock.
const LOCK_SUFFIX: &str = ".lock";

/// The identifier the registry holds for the live account `name`; `None`
/// when the account has none or is unknown. A registry that cannot be read
/// is an error, never an account without an identifier.
pub(crate) fn current_id(data_dir: &Path, name: &str) -> std::io::Result<Option<AccountId>> {
	Ok(cache::ids(data_dir)?.get(name).copied())
}

fn is_real_dir(dir: &Path) -> bool {
	std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir())
}

fn make_dir(dir: &Path) -> std::io::Result<()> {
	DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// A file beside the folder `dir`, named after it.
fn beside(dir: &Path, suffix: &str) -> PathBuf {
	let mut name = dir.as_os_str().to_owned();
	name.push(suffix);
	PathBuf::from(name)
}

/// The tag of the folder `dir`: a file beside it, outside it.
fn tag_path(dir: &Path) -> PathBuf {
	beside(dir, SUFFIX)
}

fn stamp(dir: &Path, id: AccountId) -> std::io::Result<()> {
	crate::storage::write_secret(&tag_path(dir), format!("{id}\n").as_bytes())
}

/// Take the lock of the folder `dir`, a file beside it that is never removed
/// (replacing it while somebody holds it would split the critical section).
/// The lock is held until the returned file is dropped. The parent of `dir`
/// must exist. Whoever holds it must not ask for it again: the second request
/// waits for the first, which is the same caller.
pub(crate) fn lock(dir: &Path) -> std::io::Result<File> {
	let file = OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW)
		.open(beside(dir, LOCK_SUFFIX))?;
	crate::storage::lock::lock_open(&file, &beside(dir, LOCK_SUFFIX), false)?;
	Ok(file)
}

/// The resolved data directory and `path` written under it. `path` may start
/// with the data directory as it was given or as it resolves; anything else
/// is refused.
fn under_root(data_dir: &Path, path: &Path) -> std::io::Result<(PathBuf, PathBuf)> {
	let root = data_dir.canonicalize()?;
	let tail = path
		.strip_prefix(&root)
		.or_else(|_| path.strip_prefix(data_dir))
		.map_err(|_| {
			std::io::Error::new(
				std::io::ErrorKind::InvalidInput,
				"the orphans folder is not inside the data directory",
			)
		})?;
	let path = root.join(tail);
	Ok((root, path))
}

/// Move `dir` to `<orphans>/<its name>-<a fresh identifier>`, and its tag
/// beside it. `orphans` is made under `data_dir` and checked to be inside it
/// before anything moves.
fn archive(data_dir: &Path, dir: &Path, orphans: &Path) -> std::io::Result<()> {
	let name = dir
		.file_name()
		.and_then(|name| name.to_str())
		.ok_or_else(|| std::io::Error::other("the folder has no name"))?;
	let (root, orphans) = under_root(data_dir, orphans)?;
	create_private_dir(&root, &orphans)?;
	let orphans = contained(&root, &orphans)?;
	let target = contained_child(&orphans, &format!("{name}-{}", Uuid::now_v7()))?;
	std::fs::rename(dir, &target)?;
	// The tag is kept for the operator when there is one.
	let _ = std::fs::rename(tag_path(dir), tag_path(&target));
	Ok(())
}

/// Delete the tag of the folder `dir`, when the account it was made for is
/// gone. A tag that is not there is not an error.
pub(crate) fn forget(dir: &Path) -> std::io::Result<()> {
	match std::fs::remove_file(tag_path(dir)) {
		Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
		_ => Ok(()),
	}
}

/// The error of a tag that cannot be read: not an identifier, not a plain
/// file, or not openable.
fn unreadable_tag() -> std::io::Error {
	std::io::Error::other(
		"the account identifier tag of the folder cannot be read; the folder is left as it is",
	)
}

/// Whether the folder `dir` may be read as the property of the account
/// `name`: its tag is the identifier the account holds, or there is no tag.
/// It reads the registry and the tag and changes nothing. An account without
/// an identifier owns every folder, as before. A tag that names another
/// identifier is `false`; a tag that cannot be read, or a registry that cannot
/// be read, is an error, because neither says that the folder is somebody
/// else's.
pub(crate) fn owns(data_dir: &Path, dir: &Path, name: &str) -> std::io::Result<bool> {
	let Some(current) = current_id(data_dir, name)? else {
		return Ok(true);
	};
	match marker::read_tag(&tag_path(dir)) {
		Marker::Valid(found) => Ok(found == current),
		Marker::Absent => Ok(true),
		Marker::Unreadable => Err(unreadable_tag()),
	}
}

/// `owns` for a read that answers a plain value: a folder that is not the
/// account's, or whose owner cannot be told, is not read, and the account
/// sees an empty folder.
pub(crate) fn readable(data_dir: &Path, dir: &Path, name: &str) -> bool {
	owns(data_dir, dir, name).unwrap_or_else(|error| {
		tracing::warn!(
			account = %crate::log_id::account(name),
			%error,
			"cannot tell whose a folder is; it is read as empty"
		);
		false
	})
}

/// Archive `dir` when it is the property of another account than `name`, and
/// say whether it was. Used when the account is removed: such a folder is not
/// the account's to delete and is kept for the operator. A tag or a registry
/// that cannot be read is an error and nothing moves.
pub(crate) fn archive_if_foreign(
	data_dir: &Path,
	orphans: &Path,
	dir: &Path,
	name: &str,
) -> std::io::Result<bool> {
	if !is_real_dir(dir) || owns(data_dir, dir, name)? {
		return Ok(false);
	}
	archive(data_dir, dir, orphans)?;
	Ok(true)
}

/// Make the folder `dir` of the account `name` the account's own, as
/// `claim_as` does for the identifier the registry holds for `name`. The
/// caller holds the lock of `dir`.
pub(crate) fn claim(
	data_dir: &Path,
	orphans: &Path,
	dir: &Path,
	name: &str,
) -> std::io::Result<()> {
	claim_as(data_dir, orphans, dir, current_id(data_dir, name)?)
}

/// Make the folder `dir` the own of an account that holds `current`, which the
/// caller has looked up (a satellite whose folder is not named by the account
/// that owns it, as the bounce counts are, passes it explicitly).
///
/// * No identifier, or `dir` is not a real directory: nothing happens.
/// * A tag with `current`: nothing happens.
/// * A tag with another identifier: the folder is archived and a new, empty
///   one, with the tag, takes its place.
/// * No tag and an empty folder: the tag is written.
/// * No tag and a folder with entries: nothing happens. The entries may be
///   the account's own or a previous owner's; nothing tells which, so they
///   are neither taken nor set aside.
/// * A tag that cannot be read: an error, and nothing is written over it.
///
/// The caller holds the lock of `dir`.
pub(crate) fn claim_as(
	data_dir: &Path,
	orphans: &Path,
	dir: &Path,
	current: Option<AccountId>,
) -> std::io::Result<()> {
	let Some(current) = current else {
		return Ok(());
	};
	if !is_real_dir(dir) {
		return Ok(());
	}
	match marker::read_tag(&tag_path(dir)) {
		Marker::Valid(found) if found == current => Ok(()),
		Marker::Valid(_) => {
			archive(data_dir, dir, orphans)?;
			make_dir(dir)?;
			stamp(dir, current)
		}
		Marker::Absent if std::fs::read_dir(dir)?.next().is_none() => stamp(dir, current),
		Marker::Absent => Ok(()),
		Marker::Unreadable => Err(unreadable_tag()),
	}
}

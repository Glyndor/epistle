//! The identifier of each live account, kept from the last read of
//! `account-ids.toml`.
//!
//! A write to a satellite folder asks for the identifier of its account, and
//! reading and parsing the whole registry for that would cost more the more
//! accounts the server has. The parsed table is kept per data directory and
//! reused for as long as the file has the same device, inode, size and
//! modification time. The registry is written through a staging file and a
//! rename, so every write of this crate puts a new inode in place and is seen
//! whatever the clock resolution is; the size and the time catch a file that
//! was rewritten in place. A file that cannot be read or parsed is an error
//! and is never kept.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use super::AccountId;
use super::registry::{self, Registry, Source};

/// The identifier each live account name holds.
pub(super) type Ids = HashMap<String, AccountId>;

/// How many data directories are remembered. A server has one; the bound only
/// keeps a process that opens many (a test run) from growing.
const MAX_KEPT: usize = 64;

/// What identifies one version of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
	dev: u64,
	ino: u64,
	len: u64,
	mtime_sec: i64,
	mtime_nsec: i64,
}

impl Version {
	fn of(meta: &std::fs::Metadata) -> Self {
		Self {
			dev: meta.dev(),
			ino: meta.ino(),
			len: meta.len(),
			mtime_sec: meta.mtime(),
			mtime_nsec: meta.mtime_nsec(),
		}
	}
}

type Kept = HashMap<PathBuf, (Version, Arc<Ids>)>;

static KEPT: LazyLock<Mutex<Kept>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The names of the live accounts and their identifiers, as the registry in
/// `data_dir` holds them now. A registry that is not there is an empty table;
/// one that cannot be read or understood is an error.
pub(super) fn ids(data_dir: &Path) -> std::io::Result<Arc<Ids>> {
	let path = registry::path(data_dir);
	let version = match std::fs::metadata(&path) {
		Ok(meta) => Version::of(&meta),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Arc::default()),
		Err(error) => return Err(error),
	};
	if let Some((seen, ids)) = KEPT
		.lock()
		.unwrap_or_else(PoisonError::into_inner)
		.get(&path)
		&& *seen == version
	{
		return Ok(Arc::clone(ids));
	}
	// The version was taken before the read, so a file replaced in between is
	// read as the newer one and found different at the next call.
	let ids = Arc::new(live_ids(&Registry::load(&path)?));
	let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
	if kept.len() >= MAX_KEPT {
		kept.clear();
	}
	kept.insert(path, (version, Arc::clone(&ids)));
	Ok(ids)
}

/// The live accounts of `registry` by name, the dynamic one first when a name
/// is declared in both places, and none whose identifier was retired.
fn live_ids(registry: &Registry) -> Ids {
	let mut ids = Ids::new();
	for source in [Source::Dynamic, Source::Static] {
		for entry in &registry.accounts {
			if entry.source == source && !registry.is_tombstoned(entry.id) {
				ids.entry(entry.name.clone()).or_insert(entry.id);
			}
		}
	}
	ids
}

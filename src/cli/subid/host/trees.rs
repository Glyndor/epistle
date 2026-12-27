//! Which trees the move may shift. A tree is shifted only when it is a
//! directory, not a link, owned by the account or by an id of its block, and
//! no directory above it can be changed by anybody but root and the account.
//! The system directories are refused by name, whatever they hold.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::super::table::{ACCOUNT, Block};

/// Directories that are never a tree of the move.
const SYSTEM: [&str; 9] = [
	"/", "/etc", "/usr", "/var", "/home", "/root", "/boot", "/srv", "/opt",
];

/// Check that `root` may be shifted. `Ok(true)` means it exists and is to be
/// walked, `Ok(false)` that it is missing, which is an empty tree. `account`
/// is the uid of the service account and `blocks` the subordinate blocks an
/// owner may hold.
pub(super) fn check(root: &Path, account: u32, blocks: &[Block]) -> Result<bool, String> {
	if SYSTEM.iter().any(|name| root == Path::new(name)) {
		return Err(format!(
			"{} is a system directory, which is never shifted",
			root.display()
		));
	}
	let meta = match std::fs::symlink_metadata(root) {
		Ok(meta) => meta,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(format!("cannot inspect {}: {error}", root.display())),
	};
	if meta.file_type().is_symlink() || !meta.is_dir() {
		return Err(format!(
			"{} is not a directory, or is a link",
			root.display()
		));
	}
	let owner = u64::from(meta.uid());
	let owned_by_block = blocks
		.iter()
		.any(|block| (block.start..=block.last()).contains(&owner));
	if owner != u64::from(account) && !owned_by_block {
		return Err(format!(
			"{} is owned by id {owner}, which is neither {ACCOUNT} nor an id of its block",
			root.display()
		));
	}
	for dir in root.ancestors().skip(1) {
		above(dir, account)?;
	}
	Ok(true)
}

/// Check one directory above a tree: a real directory owned by root or the
/// account, which no one else can write to. A sticky directory keeps others
/// from renaming or replacing the entries they do not own, so it passes.
fn above(dir: &Path, account: u32) -> Result<(), String> {
	let meta = std::fs::symlink_metadata(dir)
		.map_err(|error| format!("cannot inspect {}: {error}", dir.display()))?;
	if meta.file_type().is_symlink() || !meta.is_dir() {
		return Err(format!(
			"{} is not a directory, or is a link",
			dir.display()
		));
	}
	let mode = meta.mode();
	let sticky = mode & 0o1000 != 0;
	let owner = meta.uid();
	if (owner != 0 && owner != account) || (mode & 0o022 != 0 && !sticky) {
		return Err(format!(
			"{} can be changed by someone other than root and {ACCOUNT}",
			dir.display()
		));
	}
	Ok(())
}

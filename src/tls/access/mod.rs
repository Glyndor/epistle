//! Where a certificate, key or trust anchor file leads, and why it cannot be
//! read.
//!
//! The files of `[tls]` are often managed by another tool: owned by another
//! user, in directories only that user enters, behind symlinks. A bare I/O
//! error says none of that. The diagnosis names the step that fails, with its
//! owner, group and mode and the identity of the process. It only looks at
//! file system metadata and never reads or repeats the contents.

use std::path::{Component, Path, PathBuf};

use crate::config::Tls;

/// The links followed before a chain is taken to be a loop.
const MAX_LINKS: usize = 40;

/// The files of `tls` the server reads from where they are configured. With
/// `[acme]` the pair in service is the issued one under `data_dir`, so only
/// the client trust anchor is left.
pub(crate) fn configured_files(tls: &Tls, acme: bool) -> Vec<&Path> {
	let pair = (!acme).then_some([tls.cert_file.as_path(), tls.key_file.as_path()]);
	pair.into_iter()
		.flatten()
		.chain(tls.client_ca.as_deref())
		.collect()
}

/// One directory a path goes through on its way to the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hop {
	/// The directory as the configured path and its links spell it.
	pub(crate) dir: PathBuf,
	/// The directory on disk behind it, `None` when it cannot be resolved.
	pub(crate) source: Option<PathBuf>,
}

/// The directories `path` needs: its own, and that of every symlink target
/// on the way to the file.
pub(crate) fn hops(path: &Path) -> Vec<Hop> {
	let mut hops = Vec::new();
	let mut spelled = path.to_path_buf();
	let mut real = path.to_path_buf();
	for _ in 0..MAX_LINKS {
		let (Some(spelled_dir), Some(real_dir), Some(name)) =
			(spelled.parent(), real.parent(), real.file_name())
		else {
			break;
		};
		let source = std::fs::canonicalize(real_dir).ok();
		let link = source
			.as_ref()
			.and_then(|dir| std::fs::read_link(dir.join(name)).ok().map(|to| (dir, to)));
		let next =
			link.map(|(dir, to)| (normalize(&spelled_dir.join(&to)), normalize(&dir.join(&to))));
		hops.push(Hop {
			dir: spelled_dir.to_path_buf(),
			source,
		});
		let Some(next) = next else {
			break;
		};
		(spelled, real) = next;
	}
	hops
}

/// `path` with `.` and `..` resolved by name.
fn normalize(path: &Path) -> PathBuf {
	let mut out = PathBuf::new();
	for component in path.components() {
		match component {
			Component::CurDir => {}
			Component::ParentDir => {
				out.pop();
			}
			other => out.push(other),
		}
	}
	out
}

/// What stands between this process and the contents of `path`, as a text to
/// append to the I/O error.
#[cfg(unix)]
pub(crate) fn describe(path: &Path) -> String {
	unix::describe(path)
}

/// Ownership and modes are not reported on this platform.
#[cfg(not(unix))]
pub(crate) fn describe(_path: &Path) -> String {
	String::new()
}

#[cfg(unix)]
mod unix;

#[cfg(all(test, unix))]
mod tests;

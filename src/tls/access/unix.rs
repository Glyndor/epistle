//! The diagnosis on Unix: walk the path one component at a time.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::MAX_LINKS;

pub(super) fn describe(path: &Path) -> String {
	// SAFETY: geteuid and getegid take no arguments and cannot fail.
	let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
	let mut found = walk(path, uid);
	found.push(format!("this process runs as uid {uid} gid {gid}"));
	format!("; {}", found.join("; "))
}

/// The links met on the way to the file, then what stopped the read.
fn walk(path: &Path, uid: u32) -> Vec<String> {
	let mut found = Vec::new();
	let mut at = PathBuf::new();
	let mut rest: VecDeque<OsString> = path
		.components()
		.map(|component| component.as_os_str().to_os_string())
		.collect();
	let mut links = 0;
	while let Some(name) = rest.pop_front() {
		if name == "." {
			continue;
		}
		let next = at.join(&name);
		match std::fs::symlink_metadata(&next) {
			Ok(metadata) if metadata.file_type().is_symlink() => {
				links += 1;
				let Ok(target) = std::fs::read_link(&next) else {
					found.push(format!("the symlink {} cannot be read", next.display()));
					return found;
				};
				found.push(format!(
					"{} is a symlink to {}",
					next.display(),
					target.display()
				));
				if links > MAX_LINKS {
					found.push("too many symlinks".to_string());
					return found;
				}
				for component in target.components().rev() {
					rest.push_front(component.as_os_str().to_os_string());
				}
			}
			Ok(_) => at = next,
			Err(error) if error.kind() == ErrorKind::PermissionDenied => {
				found.push(format!(
					"directory {} cannot be traversed ({})",
					at.display(),
					facts(&at)
				));
				found.push(format!(
					"give uid {uid} access with a group execute bit or an ACL (setfacl -m \
					 u:{uid}:x {}); the owner can stay as it is",
					at.display()
				));
				return found;
			}
			Err(error) if error.kind() == ErrorKind::NotFound => {
				found.push(format!("{} does not exist", next.display()));
				return found;
			}
			Err(error) => {
				found.push(format!("cannot look at {}: {error}", next.display()));
				return found;
			}
		}
	}
	found.extend(file(&at, uid));
	found
}

/// What is wrong with the file the path leads to.
///
/// `walk` has already followed every link, so `at` names the file itself and
/// `O_NOFOLLOW` only refuses a link swapped in since. `O_NONBLOCK` keeps a
/// fifo from holding the diagnosis, and the type is judged on the descriptor
/// that was opened, not on a path that may have changed meanwhile.
fn file(at: &Path, uid: u32) -> Vec<String> {
	let mut options = std::fs::OpenOptions::new();
	options
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
	let not_a_file = || vec![format!("{} is not a regular file", at.display())];
	match options.open(at) {
		Ok(opened) => match opened.metadata() {
			Ok(metadata) if metadata.is_file() => {
				vec![format!("the file {} opens ({})", at.display(), facts(at))]
			}
			_ => not_a_file(),
		},
		Err(_) if !std::fs::metadata(at).is_ok_and(|metadata| metadata.is_file()) => not_a_file(),
		Err(_) => vec![
			format!("the file {} cannot be opened ({})", at.display(), facts(at)),
			format!(
				"give uid {uid} read access with a group read (chgrp and chmod g+r) or an ACL \
				 (setfacl -m u:{uid}:r {}); the owner can stay as it is",
				at.display()
			),
		],
	}
}

fn facts(path: &Path) -> String {
	match std::fs::metadata(path) {
		Ok(metadata) => format!(
			"owner {}, group {}, mode {:04o}",
			metadata.uid(),
			metadata.gid(),
			metadata.mode() & 0o7777
		),
		Err(error) => format!("owner unknown: {error}"),
	}
}

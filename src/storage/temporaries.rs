//! Temporary files that a killed write left behind in the data directory.
//!
//! A file is written under a temporary name and renamed into place once it is
//! whole. A process killed in between leaves the temporary name, which nothing
//! reads again. The server removes such files at start: only regular files that
//! carry a temporary name no writer uses twice, only once they are old, and only
//! in the data directory itself and the folders it writes into. The WebDAV trees,
//! whose names the users choose, and the folders of the operator are not walked.
//! A name that a writer can use again is left: a write in progress can put a new
//! file under it between the look at its age and its removal.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use super::staging::MIN_AGE;
use crate::util::fs_walk::{rooted, rooted_write, warning_scope};
use crate::util::path_component::{BY_ID, is_container};

/// The folders of the data directory that the server writes into. Everything
/// below them is looked through.
const WRITTEN: [&str; 27] = [
	"accounts",
	"acme",
	"blobs",
	"certs-config",
	"correspondents",
	"deliverylog",
	"dmarc-reports",
	"dns-handoff",
	"dns-publish",
	"dns-tlsa",
	"evidence",
	"fetch-sources",
	"idempotency",
	"keys",
	"migrate",
	"migrate-oauth",
	"migration-jobs",
	"mta-sts",
	"removals",
	"reports",
	"rotate",
	"scope-usage",
	"sieve-admin",
	"spool",
	"suppression",
	"undo",
	"verp",
];

/// Remove the temporary files under `data_dir` that are at least `MIN_AGE`
/// old, and return how many were removed. A link is never followed. A folder
/// that cannot be read, or a file that cannot be removed, is logged and the
/// others are still swept.
pub fn sweep(data_dir: &Path) -> u64 {
	sweep_at(data_dir, SystemTime::now())
}

/// `sweep`, judging each file's age against `now`: the start passes the
/// time it runs at, and a test passes a later one so that files written
/// now are old.
pub fn sweep_at(data_dir: &Path, now: SystemTime) -> u64 {
	let _warnings = warning_scope();
	let mut removed = 0;
	// Folders still to read, relative to `data_dir`.
	let mut pending = vec![PathBuf::new()];
	while let Some(folder) = pending.pop() {
		let path = if folder.as_os_str().is_empty() {
			data_dir.to_path_buf()
		} else {
			data_dir.join(&folder)
		};
		let entries = match rooted::read_dir(data_dir, &path) {
			Ok(entries) => entries,
			Err(error) => {
				if error.kind() != std::io::ErrorKind::NotFound {
					tracing::warn!(%error, "a folder could not be swept for temporary files");
				}
				continue;
			}
		};
		for entry in entries.flatten() {
			let file_name = entry.file_name();
			let (Some(name), Ok(kind)) = (file_name.to_str(), entry.file_type()) else {
				continue;
			};
			let child = folder.join(name);
			if kind.is_dir() {
				if is_written(data_dir, &child) {
					pending.push(child);
				}
				continue;
			}
			let old = is_temporary(&folder, name)
				&& entry
					.metadata()
					.and_then(|meta| last_change(&meta))
					.is_ok_and(|at| now.duration_since(at).is_ok_and(|age| age >= MIN_AGE));
			if !old {
				continue;
			}
			match rooted_write::remove_file(data_dir, &data_dir.join(&child)) {
				Ok(()) => removed += 1,
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				Err(error) => tracing::warn!(%error, "a temporary file could not be removed"),
			}
		}
	}
	removed
}

/// Whether the folder at `folder`, relative to the data directory, is one the
/// server writes into.
fn is_written(data_dir: &Path, folder: &Path) -> bool {
	let mut names = folder.iter().map(|name| name.to_str().unwrap_or_default());
	let Some(top) = names.next() else {
		return false;
	};
	if !WRITTEN.contains(&top) {
		return false;
	}
	if top != "accounts" {
		return true;
	}
	// `accounts/<account>/dav` and `accounts/by-id/<id>/dav` hold files under
	// the names their users gave: a user can make any name, so nothing in
	// there is taken for a temporary. `by-id` is that container only when
	// marked; otherwise it is the folder of an account of that name.
	let tree = match names.next() {
		Some(name) if name == BY_ID && is_container(&data_dir.join(top), BY_ID) => names.nth(1),
		_ => names.next(),
	};
	tree != Some("dav")
}

/// Whether `name`, in the folder `folder`, is a temporary name that no writer
/// uses twice, by its form: it carries a UUID or random digits. This is the one
/// list of the names the sweep removes. A fixed name, or one made of a process
/// id and a counter, is not in it: the writer can make it again.
fn is_temporary(folder: &Path, name: &str) -> bool {
	// A DKIM key being installed: `.<name>.<uuid>.new`.
	if let Some(stem) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".new")) {
		return stem
			.rsplit_once('.')
			.is_some_and(|(_, token)| Uuid::parse_str(token).is_ok());
	}
	// A suppression marker: `.tmp/marker-<32 hex digits>`.
	if folder.file_name().is_some_and(|parent| parent == ".tmp")
		&& let Some(random) = name.strip_prefix("marker-")
	{
		return random.len() == 32 && random.bytes().all(|byte| byte.is_ascii_hexdigit());
	}
	let Some(stem) = name.strip_suffix(".tmp") else {
		return false;
	};
	// The other writers put a UUID last: `<name>.<uuid>.tmp`, or
	// `.mta-sts-<uuid>.tmp` for the policy file.
	let token = stem
		.strip_prefix(".mta-sts-")
		.or_else(|| stem.rsplit('.').next())
		.unwrap_or_default();
	Uuid::parse_str(token).is_ok()
}

/// The last time the file was written or its metadata changed, whichever is
/// later. A rename or a `utimes` call can set the modification time back, so
/// the change time is what shows when a temporary was last touched.
fn last_change(meta: &Metadata) -> std::io::Result<SystemTime> {
	let modified = meta.modified()?;
	let changed = u64::try_from(meta.ctime()).ok().and_then(|secs| {
		let nanos = u32::try_from(meta.ctime_nsec()).ok()?;
		Some(UNIX_EPOCH + Duration::new(secs, nanos))
	});
	Ok(changed.map_or(modified, |changed| changed.max(modified)))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_user_file_named_like_a_temporary_stays_in_every_dav_tree() {
		let dir = tempfile::tempdir().unwrap();
		let name = format!("notes.{}.tmp", Uuid::now_v7());
		let kept = [
			format!("accounts/alice/dav/files/{name}"),
			format!("accounts/by-id/{}/dav/files/{name}", Uuid::now_v7()),
			"accounts/by-id/one/dav/files/.metadata.tmp".to_string(),
		];
		let swept = format!("accounts/by-id/one/{name}");
		std::fs::create_dir_all(dir.path().join("accounts/by-id")).unwrap();
		std::fs::write(dir.path().join("accounts/by-id/.by-id"), b"").unwrap();
		for path in kept.iter().chain([&swept]) {
			let path = dir.path().join(path);
			std::fs::create_dir_all(path.parent().unwrap()).unwrap();
			std::fs::write(path, b"x").unwrap();
		}
		let later = SystemTime::now() + MIN_AGE + Duration::from_secs(60);
		assert_eq!(sweep_at(dir.path(), later), 1);
		for path in &kept {
			assert!(dir.path().join(path).is_file(), "{path}");
		}
		assert!(!dir.path().join(swept).exists());
	}

	#[test]
	fn an_account_called_by_id_keeps_the_files_of_its_dav_tree() {
		let dir = tempfile::tempdir().unwrap();
		let kept = dir.path().join(format!(
			"accounts/by-id/dav/files/notes.{}.tmp",
			Uuid::now_v7()
		));
		std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
		std::fs::write(&kept, b"x").unwrap();
		let later = SystemTime::now() + MIN_AGE + Duration::from_secs(60);
		assert_eq!(sweep_at(dir.path(), later), 0);
		assert!(kept.is_file());
	}

	#[test]
	fn a_temporary_with_an_old_modification_time_but_recent_change_is_kept() {
		let dir = tempfile::tempdir().expect("tempdir");
		let path = dir
			.path()
			.join(format!("accounts.toml.{}.tmp", Uuid::now_v7()));
		std::fs::write(&path, b"{}").expect("temporary");
		let old = SystemTime::now() - MIN_AGE * 2;
		std::fs::File::options()
			.write(true)
			.open(&path)
			.and_then(|file| file.set_modified(old))
			.expect("old modification time");
		assert_eq!(sweep(dir.path()), 0);
		assert!(path.exists());
	}
}

//! The `ETag` of a resource tells apart two writes of the same size that land
//! within one modification-time tick: each write stores a new file, so the tag
//! carries the new inode. The tests pin the modification time, so only the inode
//! can tell two such writes apart.

use super::base::{alice, send, test_app};
use axum::http::StatusCode;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The modification time every write is pinned to, so the clock looks stopped.
fn pinned_time() -> SystemTime {
	SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

/// The file a request path names under `root`, found by its last component.
fn find_file(root: &Path, name: &str) -> Option<PathBuf> {
	for entry in std::fs::read_dir(root).ok()?.flatten() {
		let path = entry.path();
		if path.is_dir() {
			let found = find_file(&path, name);
			if found.is_some() {
				return found;
			}
		} else if path.file_name().is_some_and(|file| file == name) {
			return Some(path);
		}
	}
	None
}

/// Pin the modification time of the stored file `name` under `root`.
fn stop_clock(root: &Path, name: &str) {
	let path = find_file(root, name).expect("the stored file");
	std::fs::OpenOptions::new()
		.write(true)
		.open(&path)
		.expect("open the stored file")
		.set_modified(pinned_time())
		.expect("pin the modification time");
}

/// The inode number of the stored file `name` under `root`.
#[cfg(unix)]
fn inode_of(root: &Path, name: &str) -> u64 {
	use std::os::unix::fs::MetadataExt;
	let path = find_file(root, name).expect("the stored file");
	std::fs::metadata(path)
		.expect("the stored file's metadata")
		.ino()
}

/// The `ETag` a response carries.
fn etag_of(headers: &axum::http::HeaderMap) -> String {
	headers
		.get("etag")
		.expect("an ETag")
		.to_str()
		.expect("an ASCII ETag")
		.to_string()
}

#[tokio::test]
async fn two_writes_of_the_same_size_one_after_another_get_different_etags() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v1").await;
	stop_clock(dir.path(), "x.txt");
	let (_, _, headers) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	let first = etag_of(&headers);
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v2").await;
	stop_clock(dir.path(), "x.txt");
	let (_, _, headers) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	let second = etag_of(&headers);
	assert_ne!(first, second);
}

#[tokio::test]
async fn a_stale_tag_is_refused_after_a_same_size_write_in_the_same_tick() {
	// The write replaces a file that still exists, so the new file has an inode
	// of its own.
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v1").await;
	stop_clock(dir.path(), "x.txt");
	let (_, _, headers) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	let seen = etag_of(&headers);
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v2").await;
	stop_clock(dir.path(), "x.txt");
	let (status, _, _) = send(
		&app,
		"PUT",
		"/x.txt",
		Some(&alice()),
		&[("If-Match", seen)],
		b"v3",
	)
	.await;
	assert_eq!(status, StatusCode::PRECONDITION_FAILED);
	let (_, body, _) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	assert_eq!(body, b"v2");
}

#[tokio::test]
async fn a_restore_of_the_same_bytes_does_not_revive_an_old_tag() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v1").await;
	stop_clock(dir.path(), "x.txt");
	let (_, _, headers) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	let old = etag_of(&headers);
	// Holding the first file open keeps its inode taken, so the restore
	// cannot be given the same inode back.
	let held = std::fs::File::open(find_file(dir.path(), "x.txt").expect("the stored file"))
		.expect("hold the first file");
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v2").await;
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v1").await;
	stop_clock(dir.path(), "x.txt");
	drop(held);
	let (_, _, headers) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	assert_ne!(old, etag_of(&headers));
	let (status, _, _) = send(
		&app,
		"DELETE",
		"/x.txt",
		Some(&alice()),
		&[("If-Match", old)],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::PRECONDITION_FAILED);
}

/// After a `DELETE`, a same-size write in the same clock tick carries the old
/// tag only when the filesystem gives the removed file's inode number to the new
/// one. The `If-Match` with the old tag is then accepted, and is refused in every
/// other case.
#[cfg(unix)]
#[tokio::test]
async fn a_tag_of_a_deleted_file_matches_a_same_size_write_only_with_the_same_inode() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v1").await;
	stop_clock(dir.path(), "x.txt");
	let (_, _, headers) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	let seen = etag_of(&headers);
	let removed = inode_of(dir.path(), "x.txt");
	let (status, _, _) = send(&app, "DELETE", "/x.txt", Some(&alice()), &[], b"").await;
	assert_eq!(status, StatusCode::NO_CONTENT);
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v2").await;
	stop_clock(dir.path(), "x.txt");
	let reused = inode_of(dir.path(), "x.txt") == removed;
	let (status, _, _) = send(
		&app,
		"PUT",
		"/x.txt",
		Some(&alice()),
		&[("If-Match", seen)],
		b"v3",
	)
	.await;
	if reused {
		assert_eq!(status, StatusCode::NO_CONTENT);
	} else {
		assert_eq!(status, StatusCode::PRECONDITION_FAILED);
	}
}

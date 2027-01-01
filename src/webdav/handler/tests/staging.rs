//! Staging files: a write that is dropped leaves none behind, and the startup
//! sweep removes the ones an earlier run left.

use std::future::Future;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::webdav::handler::publish::{self, sweep_staging};

/// Whether a staging file is in `dir`.
fn staging_in(dir: &Path) -> bool {
	std::fs::read_dir(dir)
		.expect("read_dir")
		.flatten()
		.any(|entry| {
			entry
				.file_name()
				.to_string_lossy()
				.ends_with(".dav-staging")
		})
}

/// A file of `contents` whose modification time is `at`.
fn file_at(path: &Path, at: SystemTime) {
	std::fs::write(path, b"partial").expect("write");
	std::fs::File::options()
		.write(true)
		.open(path)
		.expect("open")
		.set_modified(at)
		.expect("set mtime");
}

#[test]
fn the_startup_sweep_removes_old_staging_files_and_keeps_the_rest() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tree = dir.path().join("accounts/alice/dav");
	std::fs::create_dir_all(tree.join("calendar")).expect("tree");
	let old = SystemTime::now() - Duration::from_secs(25 * 3600);
	let stale = [
		tree.join(".a.dav-staging"),
		tree.join("calendar/.b.dav-staging"),
	];
	for path in &stale {
		file_at(path, old);
	}
	let young = tree.join(".c.dav-staging");
	file_at(&young, SystemTime::now());
	let kept = tree.join("calendar/event.ics");
	std::fs::write(&kept, b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n").expect("event");

	sweep_staging(dir.path());

	for path in &stale {
		assert!(!path.exists(), "{} survived the sweep", path.display());
	}
	assert!(young.exists(), "a staging file of the last day was removed");
	assert!(kept.exists(), "a calendar object was removed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_is_dropped_mid_way_leaves_no_staging_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("big.bin");
	let body = vec![7u8; 128 << 20];
	let task = tokio::spawn({
		let target = target.clone();
		async move { publish::write(&target, &body).await }
	});
	// Wait until the staging file exists, then drop the request while it is
	// being written.
	let mut seen = false;
	for _ in 0..5000 {
		if staging_in(dir.path()) {
			seen = true;
			break;
		}
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	assert!(seen, "the write never staged a file");
	task.abort();
	let _ = task.await;
	// The removal runs on the blocking pool, so it is awaited here.
	let mut gone = false;
	for _ in 0..5000 {
		if !staging_in(dir.path()) {
			gone = true;
			break;
		}
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	assert!(gone, "the dropped write left a staging file behind");
	assert!(!target.exists(), "a dropped write published its target");
}

#[tokio::test]
async fn a_staging_file_whose_caller_is_gone_is_removed_when_it_is_created() {
	let dir = tempfile::tempdir().expect("tempdir");
	let staging = dir.path().join(".0190f0a4-staging.dav-staging");
	// One poll starts the creation, and then the caller is gone.
	{
		let mut creation = std::pin::pin!(publish::create_staging(&staging));
		std::future::poll_fn(|cx| {
			let _ = creation.as_mut().poll(cx);
			std::task::Poll::Ready(())
		})
		.await;
	}
	// The creation finishes on its own task, so wait for it to have run.
	tokio::time::sleep(Duration::from_millis(200)).await;
	assert!(
		!staging.exists(),
		"a file created for a caller that had gone was left behind"
	);
}

#[tokio::test]
async fn a_completed_write_leaves_only_the_target() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("note.txt");
	publish::write(&target, b"whole").await.expect("write");
	assert_eq!(std::fs::read(&target).expect("read"), b"whole");
	assert!(!staging_in(dir.path()));
}

/// The staging file in `dir`, when one is there.
fn staging_path(dir: &Path) -> Option<std::path::PathBuf> {
	std::fs::read_dir(dir)
		.expect("read_dir")
		.flatten()
		.map(|entry| entry.path())
		.find(|path| path.to_string_lossy().ends_with(".dav-staging"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sweep_during_a_write_keeps_its_staging_file_until_it_is_published() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tree = dir.path().join("accounts/alice/dav");
	std::fs::create_dir_all(&tree).expect("tree");
	let target = tree.join("big.bin");
	let body = vec![7u8; 128 << 20];
	let task = tokio::spawn({
		let target = target.clone();
		async move { publish::write(&target, &body).await }
	});
	let mut staging = None;
	for _ in 0..5000 {
		staging = staging_path(&tree);
		if staging.is_some() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	let staging = staging.expect("the write never staged a file");
	// Aged past the limit, so only the registration of the write keeps it.
	let old = SystemTime::now() - Duration::from_secs(48 * 3600);
	std::fs::File::options()
		.write(true)
		.open(&staging)
		.expect("open")
		.set_modified(old)
		.expect("set mtime");
	assert!(
		publish::in_progress(&staging),
		"the write does not hold its staging file"
	);

	sweep_staging(dir.path());

	assert!(
		staging.exists(),
		"a sweep removed the staging file of a write in progress"
	);
	task.await.expect("join").expect("write");
	assert_eq!(
		std::fs::metadata(&target).expect("target").len(),
		128u64 << 20
	);
	assert!(
		!staging.exists(),
		"the published write left its staging file"
	);
	assert!(
		!publish::in_progress(&staging),
		"the published name is still registered"
	);
}

#[test]
fn the_sweep_removes_a_staging_file_past_the_limit_and_keeps_one_under_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tree = dir.path().join("accounts/alice/dav");
	std::fs::create_dir_all(&tree).expect("tree");
	let limit = Duration::from_secs(24 * 3600);
	let minute = Duration::from_secs(60);
	let past = tree.join(".past.dav-staging");
	file_at(&past, SystemTime::now() - limit - minute);
	let under = tree.join(".under.dav-staging");
	file_at(&under, SystemTime::now() - limit + minute);

	sweep_staging(dir.path());

	assert!(!past.exists(), "a staging file past the limit survived");
	assert!(under.exists(), "a staging file under the limit was removed");
}

#[test]
fn the_sweep_leaves_an_old_file_that_is_not_staging_and_a_staging_name_outside_dav() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tree = dir.path().join("accounts/alice/dav");
	let notes = dir.path().join("accounts/alice/notes");
	std::fs::create_dir_all(&tree).expect("tree");
	std::fs::create_dir_all(&notes).expect("notes");
	let old = SystemTime::now() - Duration::from_secs(48 * 3600);
	let event = tree.join("event.ics");
	file_at(&event, old);
	let outside = notes.join(".z.dav-staging");
	file_at(&outside, old);

	sweep_staging(dir.path());

	assert!(
		event.exists(),
		"an old file that is not staging was removed"
	);
	assert!(
		outside.exists(),
		"a staging name outside a dav folder was removed"
	);
}

#[tokio::test]
async fn a_write_of_an_empty_body_gives_an_empty_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("empty.txt");

	publish::write(&target, b"").await.expect("write");

	assert_eq!(std::fs::metadata(&target).expect("target").len(), 0);
	assert!(!staging_in(dir.path()));
}

#[tokio::test]
async fn a_write_over_a_longer_file_leaves_only_the_new_content() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("note.txt");
	publish::write(&target, &vec![b'x'; 4096])
		.await
		.expect("first write");

	publish::write(&target, b"short")
		.await
		.expect("second write");

	assert_eq!(std::fs::read(&target).expect("read"), b"short");
	assert!(!staging_in(dir.path()));
}

#[tokio::test]
async fn a_write_into_a_missing_folder_fails_and_leaves_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let missing = dir.path().join("missing");
	let target = missing.join("note.txt");

	let error = publish::write(&target, b"body")
		.await
		.expect_err("a write into a missing folder succeeded");

	assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
	assert!(!missing.exists(), "the write made the missing folder");
	assert!(!target.exists(), "the write published its target");
}

#[cfg(unix)]
#[test]
fn the_sweep_does_not_follow_an_account_link_out_of_the_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let elsewhere = dir.path().join("elsewhere");
	let tree = elsewhere.join("dav");
	std::fs::create_dir_all(&tree).expect("tree");
	let outside = tree.join(format!(".{}.dav-staging", uuid::Uuid::now_v7()));
	file_at(&outside, SystemTime::now() - Duration::from_secs(48 * 3600));
	std::fs::create_dir_all(dir.path().join("accounts")).expect("accounts");
	std::os::unix::fs::symlink(&elsewhere, dir.path().join("accounts/evil")).expect("link");

	sweep_staging(dir.path());

	assert!(
		outside.exists(),
		"a staging file outside the accounts was removed through an account link"
	);
}

#[cfg(unix)]
#[test]
fn the_sweep_does_not_follow_a_staging_link_out_of_the_tree() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tree = dir.path().join("accounts/alice/dav");
	std::fs::create_dir_all(&tree).expect("tree");
	let outside = dir.path().join("outside.bin");
	file_at(&outside, SystemTime::now() - Duration::from_secs(25 * 3600));
	let link = tree.join(format!(".{}.dav-staging", uuid::Uuid::now_v7()));
	std::os::unix::fs::symlink(&outside, &link).expect("link");

	sweep_staging(dir.path());

	assert!(
		std::fs::symlink_metadata(&link).is_ok(),
		"the staging link survives the sweep"
	);
	assert!(
		outside.exists(),
		"the file the link names survives the sweep"
	);
}

#[tokio::test]
async fn a_write_onto_a_non_empty_directory_fails_and_leaves_the_directory_intact() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("tree");
	std::fs::create_dir(&target).expect("directory");
	std::fs::write(target.join("inside"), b"kept").expect("inside");
	assert!(publish::write(&target, b"new").await.is_err());
	assert_eq!(std::fs::read(target.join("inside")).expect("read"), b"kept");
	assert!(!staging_in(dir.path()), "no staging file is left behind");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_write_leaves_the_old_file_or_the_new_one_whole() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("note.bin");
	let old = vec![b'o'; 1 << 20];
	let new = vec![b'n'; 1 << 20];
	for _ in 0..50 {
		std::fs::write(&target, &old).expect("old");
		let task = tokio::spawn({
			let (target, new) = (target.clone(), new.clone());
			async move { publish::write(&target, &new).await }
		});
		task.abort();
		let _ = task.await;
		let content = std::fs::read(&target).expect("read");
		assert!(
			content == old || content == new,
			"a cancelled write left a mixture of the two files"
		);
	}
}

#[test]
fn a_staging_file_a_write_holds_open_is_kept_however_old() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tree = dir.path().join("accounts/alice/dav");
	std::fs::create_dir_all(&tree).expect("tree");
	let old = SystemTime::now() - Duration::from_secs(48 * 3600);
	let open = tree.join(".open.dav-staging");
	file_at(&open, old);
	let abandoned = tree.join(".abandoned.dav-staging");
	file_at(&abandoned, old);
	publish::set_in_progress(&open, true);

	sweep_staging(dir.path());
	publish::set_in_progress(&open, false);

	assert!(
		open.exists(),
		"the staging file of a write in progress was removed"
	);
	assert!(
		!abandoned.exists(),
		"an abandoned staging file survived the sweep"
	);
}

#[cfg(unix)]
#[tokio::test]
async fn a_copy_from_a_link_creates_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = dir.path().join("outside.txt");
	std::fs::write(&outside, b"outside").expect("outside");
	let source = dir.path().join("link.txt");
	std::os::unix::fs::symlink(&outside, &source).expect("link");
	let target = dir.path().join("copy.txt");

	assert!(publish::copy(&source, &target).await.is_err());

	assert!(!target.exists(), "a copy from a link published its target");
	assert!(
		!staging_in(dir.path()),
		"a copy from a link left a staging file"
	);
	let entries = std::fs::read_dir(dir.path()).expect("read_dir").count();
	assert_eq!(entries, 2, "a copy from a link created another entry");
}

#[cfg(unix)]
#[tokio::test]
async fn a_copy_over_a_file_keeps_the_source_mode_and_leaves_no_staging_file() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let source = dir.path().join("source.txt");
	std::fs::write(&source, b"body").expect("source");
	std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o640)).expect("mode");
	let target = dir.path().join("target.txt");
	std::fs::write(&target, b"old").expect("old");

	publish::copy(&source, &target).await.expect("copy");

	assert_eq!(std::fs::read(&target).expect("read"), b"body");
	let mode = std::fs::metadata(&target)
		.expect("metadata")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o640, "the copy did not keep the source mode");
	assert!(!staging_in(dir.path()), "a copy left a staging file");
}

#[cfg(unix)]
#[tokio::test]
async fn a_staging_name_that_is_a_link_creates_nothing_outside() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = dir.path().join("outside.txt");
	let staging = dir.path().join(".link.dav-staging");
	std::os::unix::fs::symlink(&outside, &staging).expect("link");

	assert!(publish::create_staging(&staging).await.is_err());

	assert!(!outside.exists(), "the staging link created a file outside");
}

#[test]
fn a_write_dropped_outside_a_runtime_removes_its_staging_file() {
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("note.txt");
	let mut write = Box::pin(publish::write(&target, b"body"));
	// One poll stages the file and starts its creation on the runtime.
	runtime.block_on(std::future::poll_fn(|cx| {
		let _ = write.as_mut().poll(cx);
		std::task::Poll::Ready(())
	}));
	runtime.block_on(async {
		for _ in 0..5000 {
			if staging_in(dir.path()) {
				break;
			}
			tokio::time::sleep(Duration::from_millis(1)).await;
		}
	});
	assert!(staging_in(dir.path()), "the write never staged a file");

	drop(write);

	assert!(
		!staging_in(dir.path()),
		"a write dropped outside a runtime left its staging file"
	);
	assert!(!target.exists(), "a dropped write published its target");
}

#[test]
fn the_sweep_reaches_a_moved_account_and_follows_no_other_link() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("outside");
	let accounts = dir.path().join("accounts");
	let id = "0190f0a4-7e2b-7c31-9d44-1f2a3b4c5d6e";
	let tree = accounts.join("by-id").join(id).join("dav");
	std::fs::create_dir_all(&tree).expect("tree");
	std::fs::write(accounts.join("by-id/.by-id"), b"").expect("mark");
	std::os::unix::fs::symlink(format!("by-id/{id}"), accounts.join("alice")).expect("name");
	std::fs::create_dir_all(outside.path().join("dav")).expect("outside tree");
	std::os::unix::fs::symlink(outside.path(), accounts.join("mallory")).expect("foreign link");
	let old = SystemTime::now() - Duration::from_secs(25 * 3600);
	let stale = tree.join(".a.dav-staging");
	file_at(&stale, old);
	let young = tree.join(".b.dav-staging");
	file_at(&young, SystemTime::now());
	let foreign = outside.path().join("dav/.c.dav-staging");
	file_at(&foreign, old);

	sweep_staging(dir.path());

	assert!(!stale.exists(), "a moved account was not swept");
	assert!(young.exists(), "a staging file of the last day was removed");
	assert!(
		foreign.exists(),
		"a link that is not the server's was followed"
	);
}

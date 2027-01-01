//! Staging directories left by a run that never dropped its `Stage`.

use super::*;
use crate::cli::staging::sweep;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const NAME: &str = ".epistle-staging-abcdefghijklmnop";
const TOKEN: &str = "abcdefghijklmnop";

fn no_chown(_: &File, _: &Path) -> io::Result<()> {
	Ok(())
}

/// The uid that owns `home`, which is this test's own uid.
fn me(home: &Path) -> u32 {
	fs::metadata(home).unwrap().uid()
}

/// The marker a run writes into `dir` with `TOKEN`: the token and the inode
/// of `dir` itself.
fn marker_of(dir: &Path) -> String {
	let made = fs::metadata(dir).unwrap();
	format!("{TOKEN} {}", made.ino())
}

fn orphan(home: &Path) -> PathBuf {
	let dir = home.join(NAME);
	fs::create_dir(&dir).unwrap();
	dir
}

#[test]
fn a_leftover_of_a_killed_run_is_removed_by_the_next_prepare() {
	let home = tempfile::tempdir().unwrap();
	let leftover = create(home.path()).unwrap();
	let path = leftover.path.clone();
	fs::write(path.join("key"), "private").unwrap();
	drop(leftover);

	let stage = Stage::prepare_with(&[], home.path(), 0, &no_chown, &[]).unwrap();

	assert!(!path.exists(), "the sweep removed the leftover");
	assert!(
		stage.dir.is_none(),
		"a command that stages nothing makes no copy"
	);
}

#[test]
fn a_staging_name_without_marker_with_files_stays_whole() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join("key"), "theirs").unwrap();

	let _stage = Stage::prepare_with(&[], home.path(), 0, &no_chown, &[]).unwrap();

	assert!(
		dir.join("key").exists(),
		"a directory with no marker is not cleared"
	);
}

#[test]
fn an_empty_directory_without_marker_is_removed() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(
		!dir.exists(),
		"an empty leftover of a kill before the marker goes"
	);
}

#[test]
fn a_failed_clear_keeps_the_marker_and_a_second_sweep_finishes() {
	let home = tempfile::tempdir().unwrap();
	if me(home.path()) == 0 {
		return; // root writes through a mode 0500 directory; the case needs a user
	}
	let leftover = create(home.path()).unwrap();
	let path = leftover.path.clone();
	drop(leftover);
	let sub = path.join("sub");
	fs::create_dir(&sub).unwrap();
	fs::write(sub.join("key"), "private").unwrap();
	fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(
		path.join(sweep::MARKER).is_file(),
		"the marker outlives a clear that failed"
	);

	fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(!path.exists(), "the second sweep removes everything");
}

#[test]
fn an_empty_marker_alone_is_a_kill_during_its_write() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join(sweep::MARKER), "").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(
		!dir.exists(),
		"an unfinished marker alone goes with its directory"
	);
}

#[test]
fn a_partial_marker_alone_is_a_kill_during_its_write() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join(sweep::MARKER), "abcd").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(
		!dir.exists(),
		"a partial marker alone goes with its directory"
	);
}

#[test]
fn an_empty_marker_beside_another_file_touches_nothing() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join(sweep::MARKER), "").unwrap();
	fs::write(dir.join("key"), "theirs").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(dir.join(sweep::MARKER).is_file(), "the marker stays");
	assert!(dir.join("key").exists(), "the other file stays");
}

#[test]
fn a_marker_owned_by_another_uid_proves_nothing() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join(sweep::MARKER), marker_of(&dir)).unwrap();
	fs::write(dir.join("key"), "theirs").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()) + 1);

	assert!(
		dir.join("key").exists(),
		"a marker of another uid is not trusted"
	);
}

#[test]
fn a_marker_with_another_token_proves_nothing() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join(sweep::MARKER), "zyxwvutsrqponmlk").unwrap();
	fs::write(dir.join("key"), "theirs").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(
		dir.join("key").exists(),
		"a renamed directory keeps its files"
	);
}

#[test]
fn a_marker_that_is_a_link_proves_nothing() {
	let home = tempfile::tempdir().unwrap();
	let target = tempfile::tempdir().unwrap();
	let token = target.path().join("token");
	fs::write(&token, TOKEN).unwrap();
	let dir = orphan(home.path());
	std::os::unix::fs::symlink(&token, dir.join(sweep::MARKER)).unwrap();
	fs::write(dir.join("key"), "theirs").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(dir.join("key").exists(), "a linked marker is not followed");
	assert!(token.exists(), "the link's target is untouched");
}

#[test]
fn a_marker_moved_to_another_directory_does_not_sweep_it() {
	let home = tempfile::tempdir().unwrap();
	let real = create(home.path()).unwrap();
	let real_path = real.path.clone();
	let name = real_path.file_name().unwrap().to_owned();
	drop(real);
	fs::write(real_path.join("key"), "private").unwrap();
	// The leftover is renamed away, and an impostor takes its name and marker.
	let moved = home.path().join("moved");
	fs::rename(&real_path, &moved).unwrap();
	let impostor = home.path().join(&name);
	fs::create_dir(&impostor).unwrap();
	fs::copy(moved.join(sweep::MARKER), impostor.join(sweep::MARKER)).unwrap();
	fs::write(impostor.join("key"), "theirs").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(
		impostor.join("key").exists(),
		"a marker of another directory does not clear this one"
	);

	let leftover = create(home.path()).unwrap();
	let leftover_path = leftover.path.clone();
	drop(leftover);
	fs::write(leftover_path.join("key"), "private").unwrap();
	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(!leftover_path.exists(), "the true leftover is swept");
	assert!(impostor.join("key").exists(), "the impostor is left whole");
}

#[test]
fn a_leftover_whose_marker_is_the_bare_token_stays_whole() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	fs::write(dir.join(sweep::MARKER), TOKEN).unwrap();
	fs::write(dir.join("key"), "private").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(dir.join("key").exists(), "a token alone is not a marker");
}

#[test]
fn a_regular_file_with_a_staging_name_is_not_removed() {
	let home = tempfile::tempdir().unwrap();
	let file = home.path().join(NAME);
	fs::write(&file, "theirs").unwrap();

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(file.is_file(), "a file is left in place");
}

#[test]
fn of_three_leftovers_the_one_locked_stays_and_the_two_free_go() {
	let home = tempfile::tempdir().unwrap();
	let held = create(home.path()).unwrap();
	let (first, second) = (create(home.path()).unwrap(), create(home.path()).unwrap());
	let (held_path, free) = (held.path.clone(), [first.path.clone(), second.path.clone()]);
	for path in &free {
		fs::write(path.join("key"), "private").unwrap();
	}
	drop(first);
	drop(second);

	sweep::remove_orphans(home.path(), me(home.path()));

	assert!(held_path.is_dir(), "the locked leftover stays");
	assert!(
		free.iter().all(|path| !path.exists()),
		"both free leftovers go"
	);
	drop(held);
}

#[test]
fn a_link_with_the_name_is_not_followed_and_its_target_stays() {
	let home = tempfile::tempdir().unwrap();
	let target = tempfile::tempdir().unwrap();
	fs::write(target.path().join("keep"), "theirs").unwrap();
	let link = home.path().join(NAME);
	std::os::unix::fs::symlink(target.path(), &link).unwrap();

	let _stage = Stage::prepare_with(&[], home.path(), 0, &no_chown, &[]).unwrap();

	assert!(link.is_symlink(), "the link is left in place");
	assert!(
		target.path().join("keep").exists(),
		"the target is untouched"
	);
}

#[test]
fn an_orphan_whose_lock_is_held_stays() {
	let home = tempfile::tempdir().unwrap();
	let dir = orphan(home.path());
	let holder = File::open(&dir).unwrap();
	sweep::lock(&holder).unwrap();

	let _stage = Stage::prepare_with(&[], home.path(), 0, &no_chown, &[]).unwrap();

	assert!(dir.is_dir(), "a directory a live run holds is not removed");
}

#[test]
fn two_live_directories_keep_their_own_locks() {
	let home = tempfile::tempdir().unwrap();
	let first = create(home.path()).unwrap();
	let second = create(home.path()).unwrap();
	let (kept, dropped) = (first.path.clone(), second.path.clone());

	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(
		kept.is_dir() && dropped.is_dir(),
		"both live runs keep their directories"
	);

	drop(second);
	sweep::remove_orphans(home.path(), me(home.path()));
	assert!(kept.is_dir(), "the other run still holds its directory");
	assert!(
		!dropped.exists(),
		"the directory whose lock was released is swept"
	);
}

#[test]
fn a_normal_end_leaves_nothing() {
	let home = tempfile::tempdir().unwrap();
	let secret = tempfile::tempdir().unwrap();
	let source = secret.path().join("pw");
	fs::write(&source, "s3cret\n").unwrap();
	fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
	let line: Vec<OsString> = ["migrate", "imap", "--password-file"]
		.iter()
		.map(OsString::from)
		.chain([source.into_os_string()])
		.collect();

	let stage = Stage::prepare_with(&line, home.path(), 0, &no_chown, table::STAGED).unwrap();
	assert_eq!(
		fs::read_dir(home.path()).unwrap().count(),
		1,
		"one staging directory"
	);
	let staged = stage.dir.as_ref().unwrap().path.clone();
	assert!(
		staged.join(sweep::MARKER).is_file(),
		"the marker is written before anything is handed over"
	);
	drop(stage);

	assert_eq!(
		fs::read_dir(home.path()).unwrap().count(),
		0,
		"nothing is left"
	);
}

#[test]
fn a_directory_is_swept_when_root_or_the_account_owns_it() {
	// (owner, euid, home owner): root's own, the account's, a stranger's.
	assert!(sweep::may_sweep(0, 0, 998));
	assert!(sweep::may_sweep(998, 0, 998));
	assert!(!sweep::may_sweep(1001, 0, 998));
	assert!(sweep::may_sweep(998, 998, 998));
	assert!(!sweep::may_sweep(0, 998, 998));
}

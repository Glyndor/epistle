//! Tests for where the move journal is written: a link planted where the
//! temporary file goes is never followed.

use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};

use super::super::super::mover::Host;
use super::super::System;
use crate::cli::rootless::identity::Identity;

/// A file in `dir` that the planted link points at, with the text it holds.
fn sentinel(dir: &Path) -> PathBuf {
	let path = dir.join("sentinel");
	std::fs::write(&path, "keep").unwrap();
	path
}

/// A journal directory under `dir` that only its owner can enter, as the
/// real one is, and a system whose journal is kept there.
fn system(dir: &Path) -> (System, PathBuf) {
	// SAFETY: getuid takes no arguments and cannot fail.
	let uid = unsafe { libc::getuid() };
	let journal_dir = dir.join("journal-dir");
	std::fs::DirBuilder::new()
		.mode(0o700)
		.create(&journal_dir)
		.unwrap();
	let host = System {
		uid,
		home: dir.join("home"),
		identity: Identity::new(uid, uid, vec![uid]),
		roots: Vec::new(),
		journal_dir: journal_dir.clone(),
	};
	(host, journal_dir)
}

#[test]
fn a_planted_partial_journal_is_never_followed() {
	let dir = tempfile::tempdir().unwrap();
	let (mut host, journal_dir) = system(dir.path());
	let target = sentinel(dir.path());
	symlink(&target, journal_dir.join("journal.partial")).unwrap();
	host.set_journal(Some("subuid 100000 165536 65536\n"))
		.unwrap();
	assert_eq!(
		std::fs::read_to_string(&target).unwrap(),
		"keep",
		"the file the link names must not be written"
	);
	assert_eq!(
		host.journal().unwrap().as_deref(),
		Some("subuid 100000 165536 65536\n"),
		"the journal is written in its place"
	);
}

#[test]
fn a_journal_is_read_back_and_removed_once_the_move_ends() {
	let dir = tempfile::tempdir().unwrap();
	let (mut host, _) = system(dir.path());
	assert_eq!(host.journal().unwrap(), None, "no journal before a move");
	host.set_journal(Some("unit podman.socket\nsubuid 1 2 3\n"))
		.unwrap();
	assert_eq!(
		host.journal().unwrap().as_deref(),
		Some("unit podman.socket\nsubuid 1 2 3\n")
	);
	host.set_journal(None).unwrap();
	assert_eq!(host.journal().unwrap(), None, "a finished move leaves none");
}

#[test]
fn a_journal_planted_as_a_link_is_refused_and_never_read() {
	let dir = tempfile::tempdir().unwrap();
	let (mut host, journal_dir) = system(dir.path());
	let planted = dir.path().join("planted");
	std::fs::write(&planted, "subuid 999 0 1\n").unwrap();
	symlink(&planted, journal_dir.join("journal")).unwrap();
	assert!(
		host.journal().is_err(),
		"a link where the journal is read must be refused, not followed"
	);
}

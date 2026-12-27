//! `.threads_pending`: copies whose thread is that of the message they were
//! made from, noted without waiting for the thread lock. IMAP COPY and MOVE,
//! a JMAP change of mailbox and a restore are never refused and must keep the
//! thread, so they write one line here before the copy appears, and whoever
//! takes the thread lock next turns it into a record.
//!
//! A lock of its own, held only while this small file is moved, read or
//! written, and waited for no longer than the thread lock is.
//!
//! The notes are taken out under that lock into `.threads_pending_taken` and
//! worked on without it, then those that still wait are put back. A note is in
//! one of the two files until its record is saved, so a process that stops in
//! between loses none: the next one finds them there, and one noted in both
//! is recorded once. Only the holder of the thread lock takes and puts back.

use std::fs::File;
use std::io::{self, Read, Write};

use uuid::Uuid;

use super::store::Wait;
use crate::util::fs_walk::rooted_write;
use crate::util::path_component::AccountRoot;

pub(super) const FILE: &str = ".threads_pending";
pub(super) const TAKEN: &str = ".threads_pending_taken";
const LOCK: &str = ".threads_pending_lock";

fn lock(root: &AccountRoot, wait: &Wait) -> io::Result<File> {
	let file = rooted_write::open_lock(root.data_dir(), &root.file(LOCK)?)?;
	wait.lock(&file)?;
	Ok(file)
}

fn append(root: &AccountRoot, name: &str, text: &str) -> io::Result<()> {
	let mut file = rooted_write::open_append(root.data_dir(), &root.file(name)?)?;
	// The newline in front closes a line an interrupted write left open.
	file.write_all(format!("\n{text}").as_bytes())?;
	file.sync_data()
}

pub(super) fn note(root: &AccountRoot, copy: Uuid, source: Uuid, wait: &Wait) -> io::Result<()> {
	let _held = lock(root, wait)?;
	append(root, FILE, &format!("{copy} {source}\n"))
}

/// Whether the file `name` exists and has something in it.
fn holds(root: &AccountRoot, name: &str) -> io::Result<bool> {
	match std::fs::metadata(root.file(name)?) {
		Ok(found) => Ok(found.len() > 0),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

fn text(root: &AccountRoot, name: &str) -> io::Result<String> {
	let mut text = String::new();
	match rooted_write::open_read(root.data_dir(), &root.file(name)?) {
		Ok(mut file) => {
			file.read_to_string(&mut text)?;
		}
		Err(error) if error.kind() == io::ErrorKind::NotFound => {}
		Err(error) => return Err(error),
	}
	Ok(text)
}

/// Move the notes out of the file that is written to.
pub(super) fn take(root: &AccountRoot, wait: &Wait) -> io::Result<()> {
	if !holds(root, FILE)? {
		return Ok(());
	}
	let _held = lock(root, wait)?;
	let (from, to) = (root.file(FILE)?, root.file(TAKEN)?);
	if !holds(root, TAKEN)? {
		return rooted_write::rename(root.data_dir(), &from, &to);
	}
	// Notes taken before and not put back: these join them.
	append(root, TAKEN, &text(root, FILE)?)?;
	rooted_write::remove_file(root.data_dir(), &from)
}

/// Put `left` back ahead of what was noted since, and forget the rest.
fn put_back(root: &AccountRoot, wait: &Wait, left: &str) -> io::Result<()> {
	if !left.is_empty() {
		let _held = lock(root, wait)?;
		let path = root.file(FILE)?;
		let text = format!("{left}{}", text(root, FILE)?);
		rooted_write::write_atomic(root.data_dir(), &path, text.as_bytes())?;
		rooted_write::open_read(root.data_dir(), &path)?.sync_data()?;
	}
	match rooted_write::remove_file(root.data_dir(), &root.file(TAKEN)?) {
		Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
		_ => Ok(()),
	}
}

/// Hand every noted `(copy, source)` to `keep`, without the lock, and keep
/// those it answers `true` for. An error keeps them all. The caller holds the
/// thread lock.
pub(super) fn drain(
	root: &AccountRoot,
	wait: &Wait,
	mut keep: impl FnMut(Uuid, Uuid) -> io::Result<bool>,
) -> io::Result<()> {
	if !holds(root, FILE)? && !holds(root, TAKEN)? {
		return Ok(());
	}
	take(root, wait)?;
	let taken = text(root, TAKEN)?;
	let mut left = String::new();
	let mut refused = None;
	for line in taken.lines() {
		let Some((copy, source)) = line.split_once(' ') else {
			continue;
		};
		let (Ok(copy), Ok(source)) = (Uuid::parse_str(copy), Uuid::parse_str(source)) else {
			continue;
		};
		match keep(copy, source) {
			Ok(true) => left.push_str(&format!("{line}\n")),
			Ok(false) => {}
			Err(error) => {
				refused = Some(error);
				break;
			}
		}
	}
	match refused {
		Some(error) => {
			put_back(root, wait, &taken)?;
			Err(error)
		}
		None => put_back(root, wait, &left),
	}
}

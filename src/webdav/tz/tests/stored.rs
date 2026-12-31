//! The time zone file of a calendar: what is read of it, and what happens when
//! it is replaced while it is being opened.

use super::super::{MAX_ZONE_FILE, Resolver, TIMEZONE_FILE, Zone, floating_or, stored};
use super::at;
use crate::util::fs_walk::rooted::hook;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn zone(tzid: &str) -> String {
	format!("BEGIN:VTIMEZONE\r\nTZID:{tzid}\r\nEND:VTIMEZONE\r\n")
}

/// An account with a calendar whose zone is Bogota, and a directory outside the
/// account whose zone is Madrid.
struct Tree {
	_dir: tempfile::TempDir,
	account: PathBuf,
	calendar: PathBuf,
	file: PathBuf,
	outside: PathBuf,
}

fn tree() -> Tree {
	let dir = tempfile::tempdir().expect("tempdir");
	let account = dir.path().join("account");
	let calendar = account.join("cal");
	let outside = dir.path().join("outside");
	std::fs::create_dir_all(&calendar).expect("calendar");
	std::fs::create_dir(&outside).expect("outside");
	let file = calendar.join(TIMEZONE_FILE);
	std::fs::write(&file, zone("America/Bogota")).expect("zone");
	std::fs::write(outside.join(TIMEZONE_FILE), zone("Europe/Madrid")).expect("zone");
	Tree {
		_dir: dir,
		account,
		calendar,
		file,
		outside,
	}
}

fn read(tree: &Tree) -> Option<Arc<Zone>> {
	stored(&mut Resolver::default(), &tree.account, &tree.file)
}

/// Whether the zone is five hours west of UTC, as Bogota is.
fn is_bogota(zone: &Zone) -> bool {
	zone.to_utc(at("20270301T080000Z")).0 == at("20270301T130000Z")
}

#[test]
fn the_calendars_file_gives_its_zone() {
	assert!(read(&tree()).is_some_and(|zone| is_bogota(&zone)));
}

#[test]
fn a_file_replaced_by_a_link_before_the_open_is_not_followed() {
	let tree = tree();
	let (file, target) = (tree.file.clone(), tree.outside.join(TIMEZONE_FILE));
	hook::set(move || {
		std::fs::remove_file(&file).expect("remove");
		symlink(&target, &file).expect("link");
	});
	assert!(read(&tree).is_none());
}

#[test]
fn a_file_replaced_by_a_fifo_before_the_open_is_not_waited_for() {
	let tree = tree();
	let file = tree.file.clone();
	hook::set(move || {
		std::fs::remove_file(&file).expect("remove");
		let path = std::ffi::CString::new(file.as_os_str().as_bytes()).expect("path");
		// SAFETY: `path` is a NUL-terminated string that outlives the call.
		assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
	});
	assert!(read(&tree).is_none());
}

/// Put a link to `target` where `directory` was.
fn redirect(directory: &Path, target: &Path) {
	std::fs::rename(directory, directory.with_extension("moved")).expect("rename");
	symlink(target, directory).expect("link");
}

#[test]
fn a_directory_replaced_before_it_is_opened_is_not_followed() {
	let tree = tree();
	let (calendar, outside) = (tree.calendar.clone(), tree.outside.clone());
	hook::set(move || redirect(&calendar, &outside));
	assert!(read(&tree).is_none());
}

#[test]
fn a_directory_replaced_after_it_is_opened_still_gives_its_own_file() {
	let tree = tree();
	let (calendar, outside) = (tree.calendar.clone(), tree.outside.clone());
	// The first run is before the directory is opened, the second before the
	// file is.
	hook::set(move || {
		let (calendar, outside) = (calendar.clone(), outside.clone());
		hook::set(move || redirect(&calendar, &outside));
	});
	assert!(read(&tree).is_some_and(|zone| is_bogota(&zone)));
	assert!(tree.calendar.is_symlink(), "the directory was replaced");
}

#[test]
fn a_file_over_the_cap_is_not_read() {
	let tree = tree();
	let padding = "X-PAD:x\r\n".repeat(MAX_ZONE_FILE as usize / 9 + 1);
	std::fs::write(&tree.file, zone("America/Bogota") + &padding).expect("zone");
	assert!(read(&tree).is_none());
}

#[test]
fn a_zone_file_that_cannot_be_understood_is_not_read_as_the_servers_zone() {
	let unsupported = "BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\nBEGIN:STANDARD\r\n\
	DTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\n\
	RRULE:FREQ=HOURLY\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n";
	for contents in [
		b"not a calendar".as_slice(),
		b"\xff\xfe",
		unsupported.as_bytes(),
		zone("Nowhere/Atlantis").as_bytes(),
	] {
		let tree = tree();
		std::fs::write(&tree.file, contents).expect("zone");
		let zone = floating_or(&tree.calendar, &tree.account, "America/Bogota", (0, 1));
		assert!(matches!(*zone, Zone::Unknown), "{contents:?}");
	}
}

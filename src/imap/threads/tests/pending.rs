//! The noted copies of `.threads_pending`: a pass that is refused leaves the
//! file as it was, a note after a cut-short one is kept, a copy whose source
//! never gets a thread is dropped, and a copy takes the thread of its source
//! whichever way the two are ordered.

use super::*;
use crate::imap::threads::{copied, pending, stored};
use crate::util::path_component::{AccountName, AccountRoot};

fn account_root(dir: &Path) -> AccountRoot {
	AccountName::new("alice")
		.expect("name")
		.root(dir)
		.expect("root")
}

#[test]
fn a_refused_note_stops_the_pass_and_leaves_the_file_as_it_was() {
	let (dir, _) = plain();
	let (c1, s1, c2, s2) = (
		Uuid::now_v7(),
		Uuid::now_v7(),
		Uuid::now_v7(),
		Uuid::now_v7(),
	);
	let text = format!("{c1} {s1}\n{c2} {s2}\n");
	std::fs::write(file(dir.path(), ".threads_pending"), &text).expect("write");
	let result = pending::drain(&account_root(dir.path()), &Wait::default(), |copy, _| {
		if copy == c1 {
			Ok(false)
		} else {
			Err(std::io::Error::other("refused"))
		}
	});
	assert!(result.is_err());
	assert_eq!(
		std::fs::read_to_string(file(dir.path(), ".threads_pending")).expect("read"),
		text
	);
}

#[test]
fn a_note_after_a_cut_short_one_is_kept_and_the_fragment_is_dropped() {
	let (dir, _) = plain();
	let root = account_root(dir.path());
	let (c1, c2, s2) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
	let s1 = Uuid::now_v7().to_string();
	// The first note was cut off inside its source id, with no newline.
	std::fs::write(
		file(dir.path(), ".threads_pending"),
		format!("{c1} {}", &s1[..10]),
	)
	.expect("write");
	pending::note(&root, c2, s2, &Wait::default()).expect("note");
	let mut seen = Vec::new();
	pending::drain(&root, &Wait::default(), |copy, source| {
		seen.push((copy, source));
		Ok(true)
	})
	.expect("drain");
	assert_eq!(seen, [(c2, s2)]);
	assert_eq!(
		std::fs::read_to_string(file(dir.path(), ".threads_pending")).expect("read"),
		format!("{c2} {s2}\n")
	);
}

#[test]
fn a_copy_whose_source_never_arrives_is_dropped_and_gets_no_later_thread() {
	let (dir, crypto) = plain();
	let (ghost, copy) = (Uuid::now_v7(), Uuid::now_v7());
	std::fs::create_dir_all(file(dir.path(), "new")).expect("mkdir");
	copied(dir.path(), "alice", "INBOX", copy, ghost);
	std::fs::write(
		file(dir.path(), "new").join(format!("{copy}.eml")),
		b"\r\nbody\r\n",
	)
	.expect("write");
	store::with(dir.path(), "alice", &crypto, &Wait::default(), |store| {
		store.drop_orphans(|_| false)
	})
	.expect("drop");
	let raw = message("g", "Plan", "");
	std::fs::write(file(dir.path(), "new").join(format!("{ghost}.eml")), &raw).expect("write");
	stored(dir.path(), "alice", "INBOX", ghost, &raw, &crypto);
	assert_eq!(saved(dir.path(), ghost, &crypto), Some(ghost));
	assert_eq!(saved(dir.path(), copy, &crypto), None);
}

#[test]
fn a_copy_noted_before_its_source_has_a_thread_takes_it_once_the_source_gets_one() {
	let (dir, crypto) = plain();
	let (copy, source) = (Uuid::now_v7(), Uuid::now_v7());
	std::fs::create_dir_all(file(dir.path(), "new")).expect("mkdir");
	copied(dir.path(), "alice", "INBOX", copy, source);
	std::fs::write(
		file(dir.path(), "new").join(format!("{copy}.eml")),
		message("", "Else", ""),
	)
	.expect("write");
	let raw = message("s", "Plan", "");
	std::fs::write(file(dir.path(), "new").join(format!("{source}.eml")), &raw).expect("write");
	stored(dir.path(), "alice", "INBOX", source, &raw, &crypto);
	assert_eq!(saved(dir.path(), source, &crypto), Some(source));
	assert_eq!(saved(dir.path(), copy, &crypto), Some(source));
}

#[test]
fn a_copy_is_upgraded_after_its_source_whatever_their_dates() {
	let (dir, crypto) = plain();
	let source = append(dir.path(), &message("s", "Plan", ""), &crypto);
	let copy = Uuid::now_v7();
	copied(dir.path(), "alice", "INBOX", copy, source);
	std::fs::write(
		file(dir.path(), "new").join(format!("{copy}.eml")),
		b"\r\nbody\r\n",
	)
	.expect("write");
	// The copy is the older of the two by date.
	date(dir.path(), copy, 1_000);
	date(dir.path(), source, 2_000);
	forget_threads(dir.path());
	upgrade(
		dir.path(),
		&["alice".to_string()],
		&crypto,
		&std::sync::atomic::AtomicBool::new(false),
	);
	assert_eq!(saved(dir.path(), source, &crypto), Some(source));
	assert_eq!(saved(dir.path(), copy, &crypto), Some(source));
}

#[test]
fn a_copy_that_already_has_a_saved_thread_keeps_it_and_the_file_does_not_grow() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let other = append(dir.path(), &message("2", "Other", ""), &crypto);
	let before = std::fs::read_to_string(file(dir.path(), ".threads")).expect("read");
	let raw = message("2", "Other", "");
	let thread = store::with(dir.path(), "alice", &crypto, &Wait::default(), |store| {
		store.inherit(first, other, &raw)
	})
	.expect("inherit");
	assert_eq!(thread, first);
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(
		std::fs::read_to_string(file(dir.path(), ".threads")).expect("read"),
		before
	);
}

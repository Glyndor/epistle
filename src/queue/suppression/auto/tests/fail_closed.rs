//! A list that cannot be checked is an error, never "not suppressed", and a
//! marker that is rewritten is never seen empty.

use super::ids::{ACME, NOW, TARGET, start};
use super::*;

#[test]
fn nothing_on_disk_is_not_suppressed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let found = list
		.try_blocking("bob@a.example", TARGET, NOW)
		.expect("checked");
	assert!(found.is_none());
	assert!(
		!list
			.try_is_blocked_for(&["bob@a.example", "carol@c.example"], TARGET, NOW)
			.expect("checked")
	);
}

#[test]
fn a_map_that_cannot_be_read_is_an_error_not_an_absent_tenant() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	list.publish_tenants(&start(dir.path(), ACME))
		.expect("publish");
	// The map becomes a directory: it exists and cannot be read.
	let map = list.dir.join("tenants").join("map");
	std::fs::remove_file(&map).expect("remove map");
	std::fs::create_dir(&map).expect("map as a directory");
	list.try_blocking("bob@a.example", TARGET, NOW)
		.expect_err("the map cannot be read");
	list.try_is_blocked_for(&["bob@a.example"], TARGET, NOW)
		.expect_err("the error is carried");
	assert!(
		list.is_blocked("bob@a.example", TARGET, NOW),
		"a caller that cannot carry the error is told to hold back"
	);
}

#[test]
fn a_marker_that_cannot_be_read_is_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	for broken in [Vec::new(), vec![0xff, 0xfe]] {
		std::fs::write(list.path(TARGET), &broken).expect("marker");
		list.try_blocking("", TARGET, NOW)
			.expect_err("the marker holds no entry");
	}
	std::fs::remove_file(list.path(TARGET)).expect("remove");
	// A directory where the marker belongs cannot be read either.
	std::fs::create_dir(list.path(TARGET)).expect("directory");
	list.try_blocking("", TARGET, NOW)
		.expect_err("the marker is not a file");
}

#[test]
fn a_marker_past_its_lifetime_is_not_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let text = format!("{TARGET}\n{NOW}\t550\nauto\t{}\n", NOW + 10);
	std::fs::write(list.path(TARGET), text).expect("marker");
	assert!(
		list.try_blocking("", TARGET, NOW)
			.expect("checked")
			.is_some()
	);
	assert!(
		list.try_blocking("", TARGET, NOW + 10)
			.expect("checked")
			.is_none()
	);
}

#[test]
fn rewriting_a_marker_never_shows_it_empty() {
	use std::sync::atomic::{AtomicBool, Ordering};
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	list.try_suppress_because(TARGET, "550 first", NOW)
		.expect("first write");
	let path = list.path(TARGET);
	let done = AtomicBool::new(false);
	std::thread::scope(|scope| {
		let reader = scope.spawn(|| {
			let mut reads = 0u32;
			while !done.load(Ordering::Acquire) {
				let text = std::fs::read_to_string(&path).expect("the marker is always there");
				assert!(!text.is_empty(), "a reader saw the marker empty");
				reads += 1;
			}
			reads
		});
		for round in 0..100u64 {
			list.try_suppress_because(TARGET, &format!("550 round {round}"), NOW + round)
				.expect("rewrite");
		}
		done.store(true, Ordering::Release);
		assert!(reader.join().expect("reader") > 0);
	});
	assert!(list.entry(TARGET).is_some());
}

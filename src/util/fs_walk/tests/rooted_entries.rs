use std::path::Path;

use crate::util::fs_walk::rooted::read_dir;

use super::rooted::{Layout, layout};

/// Make `root/dir/note` with five bytes and return the folder that holds it.
fn listed_note(l: &Layout) -> std::path::PathBuf {
	let dir = l.root.join("dir");
	std::fs::create_dir(&dir).expect("mkdir");
	std::fs::write(dir.join("note"), "hello").expect("write");
	dir
}

/// Whether the path an entry was listed under names the file `real`.
fn listed_as_real(listed: &Path, real: &Path) -> bool {
	use std::os::unix::fs::MetadataExt;
	let listed = std::fs::symlink_metadata(listed).expect("the listed path");
	let real = std::fs::metadata(real).expect("the real file");
	listed.ino() == real.ino() && listed.dev() == real.dev()
}

#[test]
fn an_entry_keeps_its_data_after_the_iterator_is_dropped() {
	let l = layout();
	let dir = listed_note(&l);
	let mut listing = read_dir(&l.root, &dir).expect("list");
	let entry = listing.next().expect("one entry").expect("entry");
	drop(listing);
	assert_eq!(entry.metadata().expect("metadata").len(), 5);
	assert!(listed_as_real(&entry.listed_path(), &dir.join("note")));
}

#[test]
fn an_entry_keeps_its_data_while_other_folders_open_and_close() {
	let l = layout();
	let dir = listed_note(&l);
	let mut listing = read_dir(&l.root, &dir).expect("list");
	let entry = listing.next().expect("one entry").expect("entry");
	drop(listing);
	let other = l.root.join("other");
	std::fs::create_dir(&other).expect("mkdir other");
	for _ in 0..64 {
		drop(read_dir(&l.root, &other).expect("list other"));
		drop(std::fs::File::open(&other).expect("open other"));
	}
	assert_eq!(entry.metadata().expect("metadata").len(), 5);
	assert!(listed_as_real(&entry.listed_path(), &dir.join("note")));
}

#[test]
fn entries_collected_into_a_vec_keep_their_data() {
	let l = layout();
	let dir = listed_note(&l);
	let entries: Vec<_> = read_dir(&l.root, &dir)
		.expect("list")
		.map(|entry| entry.expect("entry"))
		.collect();
	assert_eq!(entries.len(), 1);
	assert_eq!(entries[0].metadata().expect("metadata").len(), 5);
	assert!(listed_as_real(&entries[0].listed_path(), &dir.join("note")));
}

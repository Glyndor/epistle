//! A backup and the search index: the index is left out, the choice to run an
//! account without one is kept.

use crate::cli::backup::collect::collect_files;

#[test]
fn of_a_search_index_only_the_marker_that_turns_it_off_is_archived() {
	let root = tempfile::tempdir().expect("dir");
	let index = root.path().join("accounts/alice/.search-index");
	std::fs::create_dir_all(&index).expect("mkdir");
	for name in [
		"segment-00000000.seg",
		"queue",
		"initialised",
		"disabled",
		"segments.lock",
	] {
		std::fs::write(index.join(name), b"x").expect("file");
	}
	let names: Vec<String> = collect_files(root.path())
		.expect("collect")
		.into_iter()
		.map(|(name, ..)| name)
		.collect();
	assert_eq!(names, ["data/accounts/alice/.search-index/disabled"]);
}

#[test]
fn only_the_folder_of_the_index_itself_is_left_out() {
	let root = tempfile::tempdir().expect("dir");
	let other = root.path().join("accounts/alice/.search-index-old");
	std::fs::create_dir_all(&other).expect("mkdir");
	std::fs::write(other.join("segment-00000000.seg"), b"x").expect("file");
	std::fs::write(root.path().join("accounts/alice/disabled"), b"x").expect("file");
	let mut names: Vec<String> = collect_files(root.path())
		.expect("collect")
		.into_iter()
		.map(|(name, ..)| name)
		.collect();
	names.sort();
	assert_eq!(
		names,
		[
			"data/accounts/alice/.search-index-old/segment-00000000.seg",
			"data/accounts/alice/disabled",
		]
	);
}

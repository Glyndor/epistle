//! A restore keeps the compose file that is already in place: an archive taken
//! before an upgrade names an older database image, and loading it must not
//! turn the stack back to that image.

use super::lay_files;

#[test]
fn a_restore_keeps_the_compose_file_it_finds_in_place() {
	let data = tempfile::tempdir().expect("tempdir");
	let compose = data.path().join("compose");
	std::fs::create_dir_all(&compose).expect("compose dir");
	let current = "services:\n  db:\n    image: postgres:18\n";
	std::fs::write(compose.join("compose.yaml"), current).expect("current compose");
	let entries = vec![(
		"data/compose/compose.yaml".to_string(),
		0o600,
		b"services:\n  db:\n    image: postgres:15\n".to_vec(),
	)];
	lay_files(&entries, data.path()).expect("lay");
	assert_eq!(
		std::fs::read_to_string(compose.join("compose.yaml")).expect("compose"),
		current,
		"the archived compose file names an older image and is not applied"
	);
}

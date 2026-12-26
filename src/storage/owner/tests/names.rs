use super::*;

#[test]
fn the_threads_upgraded_ledger_changes_hands_at_the_top() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &["threads-upgraded"]);

	let (given, done) = handed(&data);

	assert!(given.contains(&"threads-upgraded".to_string()), "{given:?}");
	assert!(done.left.is_empty(), "{:?}", done.left);
}

#[test]
fn a_ledger_zone_made_of_dots_is_not_handed_over_and_a_zone_is() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(
		&data,
		&[
			"dns-publish/..json",
			"dns-publish/example.org.json",
			"dns-publish/.lock",
		],
	);

	let (given, _) = handed(&data);

	assert!(
		!given.contains(&"dns-publish/..json".to_string()),
		"{given:?}"
	);
	assert!(
		given.contains(&"dns-publish/example.org.json".to_string()),
		"{given:?}"
	);
	assert!(
		given.contains(&"dns-publish/.lock".to_string()),
		"{given:?}"
	);
}

use std::time::{Duration, Instant};

use super::{added_keywords, unique_keywords};

#[test]
fn keywords_keep_the_first_spelling_and_order() {
	let unique = unique_keywords(["Work", "urgent", "WORK", "later", "Urgent"]);
	assert_eq!(unique, ["Work", "urgent", "later"]);
	assert!(unique_keywords([]).is_empty());
}

#[test]
fn only_keywords_the_earlier_list_lacks_are_added() {
	let list = |names: &[&str]| {
		names
			.iter()
			.map(|name| name.to_string())
			.collect::<Vec<_>>()
	};
	let before = list(&["Work", "later"]);
	let after = list(&["work", "new", "LATER"]);
	assert_eq!(added_keywords(&before, &after), ["new"]);
	assert!(added_keywords(&before, &before).is_empty());
}

/// The fastest of three runs over `count` distinct keywords.
fn cost(count: usize) -> Duration {
	let names: Vec<String> = (0..count).map(|i| format!("k{i}")).collect();
	(0..3)
		.map(|_| {
			let start = Instant::now();
			let unique = unique_keywords(names.iter().map(String::as_str));
			assert_eq!(added_keywords(&unique, &unique).len(), 0);
			start.elapsed()
		})
		.min()
		.expect("three runs")
}

/// Eight times the keywords costs about eight times as much. A search of a
/// list for each one would cost about sixty four times as much.
#[test]
fn collecting_and_comparing_keywords_grows_with_their_number() {
	let small = cost(2_000);
	let large = cost(16_000);
	assert!(
		large < small * 24,
		"eight times the keywords cost {large:?} against {small:?}"
	);
}

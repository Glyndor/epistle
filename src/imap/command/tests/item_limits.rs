//! The caps on the items of a FETCH and the criteria of a SEARCH, and the
//! rule that an equal item or criterion is kept once.

use super::*;

#[test]
fn a_fetch_names_an_equal_item_once() {
	// 2000 copies of one item make a FETCH of one item, not of 2000 renders
	// of the same message section.
	let items = vec!["BINARY.SIZE[]"; 2000].join(" ");
	let line = format!("a1 FETCH 1 ({items})");
	let Command::Fetch { items, .. } = parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command
	else {
		panic!("not a FETCH");
	};
	assert_eq!(items, vec![FetchItem::BinarySize]);
}

#[test]
fn a_fetch_refuses_more_than_256_distinct_items() {
	let sections: Vec<String> = (1..=257).map(|n| format!("BODY[{n}]")).collect();
	let line = format!("a1 FETCH 1 ({})", sections.join(" "));
	assert!(parse(&line, DEFAULT_APPEND_LIMIT).is_err());
	// The 256th distinct item is the last one accepted.
	let line = format!("a1 FETCH 1 ({})", sections[..256].join(" "));
	let Command::Fetch { items, .. } = parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command
	else {
		panic!("not a FETCH");
	};
	assert_eq!(items.len(), 256);
}

#[test]
fn a_search_keeps_one_of_each_repeated_criterion() {
	// Criteria are ANDed, so a repeat changes nothing and is not evaluated.
	let keys = vec!["FROM x"; 1000].join(" ");
	let line = format!("a1 SEARCH {keys}");
	let Command::Search { criteria, .. } =
		parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command
	else {
		panic!("not a SEARCH");
	};
	assert_eq!(criteria.len(), 1);
}

#[test]
fn a_search_refuses_more_than_256_distinct_criteria() {
	let keys: Vec<String> = (1..=257).map(|n| format!("LARGER {n}")).collect();
	let line = format!("a1 SEARCH {}", keys.join(" "));
	assert!(parse(&line, DEFAULT_APPEND_LIMIT).is_err());
	let line = format!("a1 SEARCH {}", keys[..256].join(" "));
	let Command::Search { criteria, .. } =
		parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command
	else {
		panic!("not a SEARCH");
	};
	assert_eq!(criteria.len(), 256);
}

#[test]
fn a_repeat_after_256_distinct_items_is_not_a_257th_item() {
	let mut sections: Vec<String> = (1..=256).map(|n| format!("BODY[{n}]")).collect();
	sections.push("BODY[1]".to_string());
	let line = format!("a1 FETCH 1 ({})", sections.join(" "));
	let Command::Fetch { items, .. } = parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command
	else {
		panic!("not a FETCH");
	};
	assert_eq!(items.len(), 256);
}

#[test]
fn a_repeat_after_256_distinct_criteria_is_not_a_257th_criterion() {
	let mut keys: Vec<String> = (1..=256).map(|n| format!("LARGER {n}")).collect();
	keys.push("LARGER 1".to_string());
	let line = format!("a1 SEARCH {}", keys.join(" "));
	let Command::Search { criteria, .. } =
		parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command
	else {
		panic!("not a SEARCH");
	};
	assert_eq!(criteria.len(), 256);
}

#[test]
fn repeated_return_options_sort_keys_status_items_and_entries_count_once() {
	let command = |line: String| parse(&line, DEFAULT_APPEND_LIMIT).expect("parses").command;
	let many = |word: &str| vec![word; 2000].join(" ");

	let line = format!("a1 SEARCH RETURN ({}) ALL", many("ALL"));
	let Command::Search { return_opts, .. } = command(line) else {
		panic!("not a SEARCH");
	};
	assert_eq!(return_opts.map(|opts| opts.len()), Some(1));

	let line = format!("a1 SORT ({}) UTF-8 ALL", many("REVERSE DATE"));
	let Command::Sort { keys, .. } = command(line) else {
		panic!("not a SORT");
	};
	assert_eq!(keys.len(), 1);

	let line = format!("a1 STATUS INBOX ({})", many("UNSEEN"));
	let Command::Status { items, .. } = command(line) else {
		panic!("not a STATUS");
	};
	assert_eq!(items.len(), 1);

	let line = format!("a1 GETMETADATA INBOX ({})", many("/private/comment"));
	let Command::GetMetadata { entries, .. } = command(line) else {
		panic!("not a GETMETADATA");
	};
	assert_eq!(entries.len(), 1);
}

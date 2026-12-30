use std::cell::Cell;

use super::*;

/// A header block whose `name` field lists `count` distinct addresses.
fn listing(name: &str, count: usize) -> Vec<u8> {
	let list: Vec<String> = (0..count).map(|n| format!("u{n}@example.org")).collect();
	format!("{name}: {}\r\n\r\n", list.join(",\r\n ")).into_bytes()
}

#[test]
fn no_value_is_read_after_the_first_address_past_the_cap() {
	let read = Cell::new(0);
	let values = (0..10_000).map(|n| {
		read.set(read.get() + 1);
		format!("u{n}@example.org")
	});
	let (addresses, complete) = distinct_addresses(values);
	assert_eq!(addresses.len(), MAX_AUTHOR_ADDRESSES);
	assert!(!complete);
	assert_eq!(read.get(), MAX_AUTHOR_ADDRESSES + 1);
}

#[test]
fn a_repeated_address_does_not_count_towards_the_cap() {
	let values = (0..MAX_AUTHOR_ADDRESSES * 3).map(|_| "u@example.org".to_string());
	assert_eq!(
		distinct_addresses(values),
		(vec!["u@example.org".to_string()], true)
	);
}

#[test]
fn a_from_over_the_address_cap_is_unreadable() {
	let at = listing("From", MAX_AUTHOR_ADDRESSES);
	let over = listing("From", MAX_AUTHOR_ADDRESSES + 1);
	assert_eq!(
		author_domain(&at),
		AuthorDomain::One("example.org".to_string())
	);
	assert_eq!(author_domain(&over), AuthorDomain::Unreadable);
}

#[test]
fn a_sender_over_the_address_cap_is_unreadable() {
	assert!(!sender_unreadable(&listing("Sender", MAX_AUTHOR_ADDRESSES)));
	assert!(sender_unreadable(&listing(
		"Sender",
		MAX_AUTHOR_ADDRESSES + 1
	)));
}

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
fn a_from_over_the_address_cap_keeps_its_author_domain() {
	let over = listing("From", MAX_AUTHOR_ADDRESSES + 1);
	assert_eq!(
		author_domain(&over),
		AuthorDomain::One("example.org".to_string())
	);
}

#[test]
fn a_sender_over_the_address_cap_is_unreadable() {
	assert!(!sender_unreadable(&listing("Sender", MAX_AUTHOR_ADDRESSES)));
	assert!(sender_unreadable(&listing(
		"Sender",
		MAX_AUTHOR_ADDRESSES + 1
	)));
}

#[test]
fn sender_addresses_are_counted_across_two_fields() {
	let field = |local: &str, count: usize| {
		let list: Vec<String> = (0..count)
			.map(|n| format!("{local}{n}@example.org"))
			.collect();
		format!("Sender: {}\r\n", list.join(",\r\n "))
	};
	let half = MAX_AUTHOR_ADDRESSES / 2;
	let at = field("a", half) + &field("b", half) + "\r\n";
	let over = field("a", half) + &field("b", half + 1) + "\r\n";
	assert!(!sender_unreadable(at.as_bytes()));
	assert!(sender_unreadable(over.as_bytes()));
}

/// A header block whose `name` field lists `MAX_AUTHOR_ADDRESSES` distinct
/// addresses and then the first one again.
fn listing_with_a_repeat(name: &str) -> Vec<u8> {
	let mut list: Vec<String> = (0..MAX_AUTHOR_ADDRESSES)
		.map(|n| format!("u{n}@example.org"))
		.collect();
	list.push("u0@example.org".to_string());
	format!("{name}: {}\r\n\r\n", list.join(",\r\n ")).into_bytes()
}

#[test]
fn a_repeat_at_the_cap_stays_within_it() {
	assert!(!sender_unreadable(&listing_with_a_repeat("Sender")));
	assert_eq!(
		all_addresses(&listing_with_a_repeat("From")).len(),
		MAX_AUTHOR_ADDRESSES
	);
}

#[test]
fn all_addresses_stops_at_the_cap_and_keeps_the_first() {
	let addresses = all_addresses(&listing("From", MAX_AUTHOR_ADDRESSES + 50));
	let first: Vec<String> = (0..MAX_AUTHOR_ADDRESSES)
		.map(|n| format!("u{n}@example.org"))
		.collect();
	assert_eq!(addresses, first);
}

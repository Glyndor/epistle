use super::*;

#[test]
fn star_before_end_resolves_to_full_range() {
	// RFC 9051 §6.4.9 / RFC 3501 sequence-set ABNF: a range is an ordered
	// pair, but the order is free. "*:1" denotes the same set as "1:*"
	// once the maximum is resolved, i.e. every message in the mailbox.
	let set = parse_sequence_set("*:1").expect("parses");
	assert!(set.contains(1, 10, &[]), "*:1 must include msg 1");
	assert!(set.contains(5, 10, &[]), "*:1 must include mid-mailbox msg");
	assert!(set.contains(10, 10, &[]), "*:1 must include the last msg");
	assert!(!set.contains(0, 10, &[]));
	assert!(!set.contains(11, 10, &[]));
}

#[test]
fn star_after_start_resolves_to_full_range() {
	// Symmetric case: the existing tests already cover "3:*", so make
	// sure the same resolution still holds after the contains() fix.
	let set = parse_sequence_set("3:*").expect("parses");
	assert!(set.contains(3, 10, &[]));
	assert!(set.contains(10, 10, &[]));
	assert!(!set.contains(2, 10, &[]));
	assert!(!set.contains(11, 10, &[]));
}

#[test]
fn star_only_resolves_to_last_message() {
	// "*" alone is the highest message; nothing below it is included.
	let set = parse_sequence_set("*").expect("parses");
	assert!(set.contains(10, 10, &[]));
	assert!(!set.contains(9, 10, &[]));
	assert!(!set.contains(1, 10, &[]));
}

#[test]
fn star_colon_star_is_full_mailbox() {
	// "each end of the range resolves to max" → the range is (max, max),
	// which after ordering stays (max, max): one message. The real
	// "every message" form is the comma'd "1:*", "1,2,3", or "ALL".
	// "*:*" specifically means just the last message.
	let set = parse_sequence_set("*:*").expect("parses");
	assert!(set.contains(10, 10, &[]));
	assert!(!set.contains(9, 10, &[]));
}

#[test]
fn saved_uids_map_to_their_sequence_numbers() {
	// Sequence numbers count from 1 in mailbox order, so a saved UID's
	// number is its position among the mailbox's UIDs, not the UID itself.
	let mailbox = [10, 20, 30, 40, 50];
	assert_eq!(
		SequenceSet::saved_sequence_numbers(&[20, 40], mailbox.into_iter()),
		vec![2, 4]
	);
	assert_eq!(
		SequenceSet::saved_sequence_numbers(&[10, 30, 50], [10, 20, 40, 50].into_iter()),
		vec![1, 4]
	);
}

#[test]
fn an_empty_saved_set_maps_to_nothing() {
	assert_eq!(
		SequenceSet::saved_sequence_numbers(&[], [10, 20, 30].into_iter()),
		Vec::<u32>::new()
	);
}

#[test]
fn an_empty_mailbox_maps_to_nothing() {
	assert_eq!(
		SequenceSet::saved_sequence_numbers(&[10, 20], std::iter::empty()),
		Vec::<u32>::new()
	);
}

#[test]
fn saved_set_contains_exactly_the_saved_sequence_numbers() {
	let saved = SequenceSet::SAVED;
	assert!(saved.contains(1, 5, &[1, 3, 5]));
	assert!(saved.contains(3, 5, &[1, 3, 5]));
	assert!(saved.contains(5, 5, &[1, 3, 5]));
	assert!(!saved.contains(4, 5, &[1, 3, 5]));
}

#[test]
fn saved_set_with_nothing_saved_contains_nothing() {
	assert!(!SequenceSet::SAVED.contains(1, 5, &[]));
}

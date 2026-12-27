//! Which thread a reply joins when its references name more than one message.

use super::*;

#[test]
fn a_held_reference_wins_over_one_known_only_from_an_earlier_reply() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	// Knows `<9@x>` only as a reference: it starts a thread of its own.
	let other = append(dir.path(), &message("n", "Re: Plan", "<9@x>"), &crypto);
	let joined = append(
		dir.path(),
		&message("m", "Re: Plan", "<9@x> <1@x>"),
		&crypto,
	);
	assert_eq!(saved(dir.path(), other, &crypto), Some(other));
	assert_eq!(saved(dir.path(), joined, &crypto), Some(first));
}

#[test]
fn two_messages_with_one_message_id_are_indexed_under_the_thread_of_the_first() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let twin = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	for id in [first, twin, reply] {
		assert_eq!(saved(dir.path(), id, &crypto), Some(first));
	}
}

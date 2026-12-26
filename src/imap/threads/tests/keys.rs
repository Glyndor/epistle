//! What a header decides a thread by: the references kept per message, and
//! which header lines are read.

use super::*;
use crate::imap::threads::keys::Keys;

/// `<r{n}@x>` for each `n`, separated by spaces, as a References header holds
/// them.
fn refs(numbers: impl IntoIterator<Item = usize>) -> String {
	numbers
		.into_iter()
		.map(|n| format!("<r{n}@x>"))
		.collect::<Vec<_>>()
		.join(" ")
}

#[test]
fn a_message_with_seventeen_references_saves_the_first_and_the_last_fifteen() {
	let all = Keys::of(&message("x", "Plan", &refs(0..17)));
	let kept = Keys::of(&message("x", "Plan", &refs([0].into_iter().chain(2..17))));
	let trimmed = all.trimmed();
	assert_eq!(trimmed.references.len(), 16);
	assert_eq!(trimmed.references, kept.references);
}

#[test]
fn a_message_with_sixteen_references_saves_all_of_them() {
	let keys = Keys::of(&message("x", "Plan", &refs(0..16)));
	let trimmed = keys.clone().trimmed();
	assert_eq!(trimmed.references.len(), 16);
	assert_eq!(trimmed.references, keys.references);
}

#[test]
fn a_reply_to_the_last_of_twenty_references_joins_the_parent_held_there() {
	let (dir, crypto) = plain();
	let parent = append(dir.path(), &message("r19", "Plan", ""), &crypto);
	let reply = append(
		dir.path(),
		&message("reply", "Re: Plan", &refs(0..20)),
		&crypto,
	);
	assert_eq!(saved(dir.path(), reply, &crypto), Some(parent));
}

#[test]
fn a_references_header_folded_over_two_lines_is_read_in_full() {
	let (dir, crypto) = plain();
	let parent = append(dir.path(), &message("1", "Plan", ""), &crypto);
	// The parent is the second line of the folded header.
	let reply = append(
		dir.path(),
		b"From: a@example.org\r\nSubject: Re: Plan\r\nMessage-ID: <2@x>\r\nReferences: <r0@x>\r\n\t<1@x>\r\n\r\nbody\r\n",
		&crypto,
	);
	assert_eq!(saved(dir.path(), reply, &crypto), Some(parent));
}

#[test]
fn a_references_line_in_the_body_is_not_read_as_a_header() {
	let (dir, crypto) = plain();
	append(dir.path(), &message("1", "Plan", ""), &crypto);
	// Same base subject as the parent, so only the header could join it.
	let reply = append(
		dir.path(),
		b"From: a@example.org\r\nSubject: Re: Plan\r\nMessage-ID: <2@x>\r\n\r\nReferences: <1@x>\r\n",
		&crypto,
	);
	assert_eq!(saved(dir.path(), reply, &crypto), Some(reply));
}

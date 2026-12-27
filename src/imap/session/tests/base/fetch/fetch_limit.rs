//! A FETCH answer is built in memory, so it stops at a cap and tells the
//! client to ask for the rest.

use super::{deliver, logged_in};

fn mailbox_of(messages: usize, size: usize) -> (tempfile::TempDir, super::Session) {
	let dir = tempfile::tempdir_in(".").unwrap();
	let body = vec![b'x'; size];
	let raw = [b"Subject: big\r\n\r\n".as_slice(), body.as_slice()].concat();
	for _ in 0..messages {
		deliver(dir.path(), &raw);
	}
	let mut session = logged_in(dir.path());
	session.command_line("s SELECT INBOX");
	(dir, session)
}

fn count(text: &str, needle: &str) -> usize {
	text.matches(needle).count()
}

#[test]
fn a_fetch_over_the_cap_stops_between_messages_and_answers_no_limit() {
	let (_dir, mut session) = mailbox_of(10, 1000);
	session.fetch_response_limit = 2500;
	let text = String::from_utf8(session.command_line("f FETCH 1:* (BODY.PEEK[])").bytes).unwrap();
	// Three messages (each about 1 KiB) bring the answer past 2500 octets.
	assert_eq!(count(&text, " FETCH (BODY[]"), 3, "{text}");
	assert!(
		text.ends_with(
			"f NO [LIMIT] FETCH answer too large, fetch the remaining messages in another command\r\n"
		),
		"the tagged answer must be NO [LIMIT]: {}",
		text.lines().last().unwrap_or_default()
	);
}

#[test]
fn the_first_message_is_sent_whole_even_when_it_alone_is_over_the_cap() {
	let (_dir, mut session) = mailbox_of(3, 1000);
	session.fetch_response_limit = 10;
	let text = String::from_utf8(session.command_line("f FETCH 1:* (BODY.PEEK[])").bytes).unwrap();
	assert_eq!(count(&text, " FETCH (BODY[]"), 1, "{text}");
	assert!(text.contains("f NO [LIMIT]"), "{text}");
}

#[test]
fn a_large_second_message_is_not_sent_after_the_first_exceeds_the_cap() {
	let dir = tempfile::tempdir_in(".").unwrap();
	for size in [1000, 200_000] {
		let body = vec![b'x'; size];
		let raw = [b"Subject: big\r\n\r\n".as_slice(), body.as_slice()].concat();
		deliver(dir.path(), &raw);
	}
	let mut session = logged_in(dir.path());
	session.command_line("s SELECT INBOX");
	session.fetch_response_limit = 10;
	let text = String::from_utf8(
		session
			.command_line("f FETCH 1:* (BODY.PEEK[] BODY.PEEK[])")
			.bytes,
	)
	.unwrap();
	assert_eq!(count(&text, "* 1 FETCH (BODY[]"), 1, "{text}");
	assert!(!text.contains("* 2 FETCH"), "{text}");
	assert!(text.ends_with(BETWEEN_MESSAGES), "{text}");
}

#[test]
fn a_message_refused_by_the_cap_keeps_its_unseen_flag_and_the_one_sent_is_seen() {
	let dir = tempfile::tempdir_in(".").unwrap();
	for size in [1000, 200_000] {
		let body = vec![b'x'; size];
		let raw = [b"Subject: big\r\n\r\n".as_slice(), body.as_slice()].concat();
		deliver(dir.path(), &raw);
	}
	let mut session = logged_in(dir.path());
	session.command_line("s SELECT INBOX");
	session.fetch_response_limit = 10;
	let text = String::from_utf8(session.command_line("f FETCH 1:2 (BODY[])").bytes).unwrap();
	assert!(text.contains("* 1 FETCH"), "{text}");
	assert!(!text.contains("* 2 FETCH"), "{text}");
	let second = String::from_utf8(session.command_line("g FETCH 2 (FLAGS)").bytes).unwrap();
	assert!(!second.contains("\\Seen"), "{second}");
	let first = String::from_utf8(session.command_line("h FETCH 1 (FLAGS)").bytes).unwrap();
	assert!(first.contains("\\Seen"), "{first}");
}

#[test]
fn a_fetch_under_the_cap_completes() {
	let (_dir, mut session) = mailbox_of(3, 100);
	let text = String::from_utf8(session.command_line("f FETCH 1:* (BODY.PEEK[])").bytes).unwrap();
	assert_eq!(count(&text, " FETCH (BODY[]"), 3, "{text}");
	assert!(text.ends_with("f OK FETCH completed\r\n"), "{text}");
}

const TOO_MUCH: &str =
	"f NO [LIMIT] FETCH asks for too much of one message, ask for fewer items\r\n";
const BETWEEN_MESSAGES: &str =
	"f NO [LIMIT] FETCH answer too large, fetch the remaining messages in another command\r\n";

#[test]
fn an_item_named_many_times_stops_at_the_cap_of_one_message() {
	let (_dir, mut session) = mailbox_of(1, 1000);
	session.fetch_response_limit = 10;
	// An item named twice is answered once, so each is a partial of its own.
	let items: String = (0..200).map(|i| format!("BODY[]<{i}.1000> ")).collect();
	let text =
		String::from_utf8(session.command_line(&format!("f FETCH 1 ({items})")).bytes).unwrap();
	// Two hundred copies are about 160 KiB; nothing of the message is sent and
	// it stays unread.
	assert_eq!(text, TOO_MUCH);
	let flags = String::from_utf8(session.command_line("g FETCH 1 (FLAGS)").bytes).unwrap();
	assert!(!flags.contains("\\Seen"), "{flags}");
}

#[test]
fn sections_that_overlap_on_a_large_message_stop_at_the_cap() {
	let (_dir, mut session) = mailbox_of(1, 100_000);
	session.fetch_response_limit = 10;
	let text = String::from_utf8(
		session
			.command_line("f FETCH 1 (BODY.PEEK[] BODY.PEEK[TEXT] BODY.PEEK[TEXT]<1.99000>)")
			.bytes,
	)
	.unwrap();
	assert_eq!(text, TOO_MUCH);
}

#[test]
fn a_few_items_of_one_message_stay_under_its_cap() {
	let (_dir, mut session) = mailbox_of(1, 1000);
	session.fetch_response_limit = 10;
	let text = String::from_utf8(
		session
			.command_line("f FETCH 1 (BODY.PEEK[] BODY.PEEK[] BODY.PEEK[HEADER] FLAGS)")
			.bytes,
	)
	.unwrap();
	assert!(text.ends_with("f OK FETCH completed\r\n"), "{text}");
}

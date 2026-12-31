//! What reaches the owner, and what it costs of the day's count.

use std::fs;
use std::path::Path;

use mail_parser::MessageParser;

use super::super::PER_DAY;
use super::super::scheduler::scan_account;
use super::{ATTENDEE, OWNER, account, at, event, keys, put, scan, sink};
use crate::smtp::session::AcceptedMessage;

/// One event due at the time the scans of these tests run.
fn due_event(root: &Path) {
	put(
		root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
}

#[test]
fn refused_deliveries_leave_the_day_count_and_the_alarm_is_sent_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_refused");
	due_event(&root);
	let now = at("20300101T094500Z");
	for _ in 0..=PER_DAY {
		scan_account(&root, "a_refused", now, OWNER, false, &|_| {
			Err("no".to_string())
		});
	}
	let sent = sink();
	scan(&root, "a_refused", "20300101T094600Z", false, &sent);
	scan(&root, "a_refused", "20300101T094700Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_email_that_cannot_be_written_takes_nothing_of_the_day_count() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_unwritable");
	due_event(&root);
	let sent = sink();
	// An address with a line break cannot go into a header.
	for _ in 0..=PER_DAY {
		scan_account(
			&root,
			"a_unwritable",
			at("20300101T094500Z"),
			"owner\n@example.org",
			false,
			&super::deliver_into(&sent),
		);
	}
	assert!(sent.borrow().is_empty());
	scan(&root, "a_unwritable", "20300101T094600Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn an_attendee_named_inside_the_alarm_is_not_written_to() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_alarm_attendee");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M").replace(
			"ACTION:EMAIL\r\n",
			&format!("ACTION:EMAIL\r\nATTENDEE:mailto:{ATTENDEE}\r\n"),
		),
	);
	let sent = sink();
	scan(&root, "a_alarm_attendee", "20300101T094500Z", true, &sent);
	let sent = sent.into_inner();
	assert_eq!(sent.len(), 1);
	assert_eq!(sent[0].recipients, [OWNER]);
	let text = String::from_utf8_lossy(&sent[0].data).into_owned();
	assert!(!text.contains(ATTENDEE), "{text}");
}

/// The `Subject` and the whole text of each message sent.
fn texts(sent: Vec<AcceptedMessage>) -> Vec<String> {
	sent.iter()
		.map(|message| String::from_utf8_lossy(&message.data).into_owned())
		.collect()
}

#[test]
fn control_characters_of_a_summary_become_spaces() {
	for (name, summary, subject) in [
		("a_bel", "Stand\u{7}up", "Subject: Reminder: Stand up\r\n"),
		(
			"a_break",
			"Standup\rBcc: mallory@example.net",
			"Subject: Reminder: Standup Bcc: mallory@example.net\r\n",
		),
		(
			"a_only_controls",
			"\u{7}",
			"Subject: Reminder: (no title)\r\n",
		),
	] {
		let data = tempfile::tempdir().expect("tempdir");
		let root = account(data.path(), name);
		put(
			&root,
			"one.ics",
			&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M").replace("Standup", summary),
		);
		let sent = sink();
		scan(&root, name, "20300101T094500Z", false, &sent);
		let sent = texts(sent.into_inner());
		assert_eq!(sent.len(), 1, "{name}");
		assert!(sent[0].contains(subject), "{}", sent[0]);
		assert!(!sent[0].contains("\nBcc:"), "{}", sent[0]);
	}
}

#[test]
fn the_earliest_due_of_more_alarms_than_a_day_sends_is_among_them() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_earliest");
	let one = |uid: usize, summary: &str, trigger: &str| {
		format!(
			"BEGIN:VEVENT\r\nUID:e{uid}\r\nDTSTART:20300101T100000Z\r\nSUMMARY:{summary}\r\n\
			 BEGIN:VALARM\r\nACTION:EMAIL\r\n{trigger}\r\nEND:VALARM\r\nEND:VEVENT\r\n"
		)
	};
	let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
	for uid in 0..PER_DAY {
		ics.push_str(&one(uid, "Bad\u{7}", "TRIGGER:-PT15M"));
	}
	// Last in the file, and due before all the others.
	ics.push_str(&one(PER_DAY, "Valid", "TRIGGER:-PT20M"));
	ics.push_str("END:VCALENDAR\r\n");
	put(&root, "many.ics", &ics);
	let sent = sink();
	scan(&root, "a_earliest", "20300101T094500Z", false, &sent);
	let sent = texts(sent.into_inner());
	assert_eq!(sent.len(), PER_DAY);
	assert!(
		sent[0].contains("Subject: Reminder: Valid\r\n"),
		"{}",
		sent[0]
	);
}

#[test]
fn an_event_repeated_each_minute_sends_one_email_in_45_scans() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_minutely");
	put(
		&root,
		"one.ics",
		&event(
			"one",
			"20300101T100000Z",
			Some("FREQ=MINUTELY"),
			"TRIGGER:PT0S",
		),
	);
	let sent = sink();
	let start = at("20300101T100000Z");
	for minute in 0..45 {
		scan_account(
			&root,
			"a_minutely",
			start + minute * 60,
			OWNER,
			false,
			&super::deliver_into(&sent),
		);
	}
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_long_title_is_cut_in_the_subject_and_whole_in_the_body() {
	for (name, letter) in [("a_long_ascii", "a"), ("a_long_other", "ñ")] {
		let data = tempfile::tempdir().expect("tempdir");
		let root = account(data.path(), name);
		let title = letter.repeat(1000);
		put(
			&root,
			"one.ics",
			&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M").replace("Standup", &title),
		);
		let sent = sink();
		scan(&root, name, "20300101T094500Z", false, &sent);
		let sent = sent.into_inner();
		assert_eq!(sent.len(), 1, "{name}");
		let longest = sent[0]
			.data
			.split(|&byte| byte == b'\n')
			.map(<[u8]>::len)
			.max();
		// The CR of the line ending is still on each piece.
		assert!(longest.is_some_and(|octets| octets <= 999), "{longest:?}");
		let message = MessageParser::default()
			.parse(&sent[0].data)
			.expect("parse");
		assert_eq!(
			message.subject(),
			Some(format!("Reminder: {}…", letter.repeat(200)).as_str())
		);
		let body = message.body_text(0).expect("text");
		assert_eq!(body.trim_end(), format!("Reminder: {title}"));
	}
}

/// A link in a calendar is not followed, so an object outside the account is
/// not read.
#[test]
fn a_link_to_an_object_outside_the_account_is_not_read() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_link");
	let outside = data.path().join("outside.ics");
	fs::write(
		&outside,
		event("outside", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("outside object");
	std::os::unix::fs::symlink(&outside, root.join("dav").join("calendar").join("x.ics"))
		.expect("symlink");
	let sent = sink();
	scan(&root, "a_link", "20300101T095500Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

/// An object over the size CalDAV allows is left out, and the others are sent.
#[test]
fn an_object_over_the_cap_is_skipped_and_the_next_one_is_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_large");
	let padding = "x".repeat(crate::webdav::report_bounds::MAX_RESOURCE_BYTES as usize);
	let large = event("large", "20300101T100000Z", None, "TRIGGER:-PT15M").replace(
		"SUMMARY:Standup",
		&format!("SUMMARY:Large\r\nDESCRIPTION:{padding}"),
	);
	put(&root, "a.ics", &large);
	put(
		&root,
		"b.ics",
		&event("small", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a_large", "20300101T095500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

/// A `UID` or a `TRIGGER` line of the longest length is read; one octet more
/// gives no alarm, and the event beside it keeps its own.
#[test]
fn a_uid_or_trigger_too_long_has_no_alarm() {
	let pad = |length: usize| {
		let fill = "x".repeat(length - "TRIGGER;X-PAD=:-PT15M".len());
		format!("TRIGGER;X-PAD={fill}:-PT15M")
	};
	let cases = [
		(
			"a_uid_max",
			"u".repeat(1024),
			"TRIGGER:-PT15M".to_string(),
			2,
		),
		(
			"a_uid_over",
			"u".repeat(1025),
			"TRIGGER:-PT15M".to_string(),
			1,
		),
		("a_line_max", "long".to_string(), pad(256), 2),
		("a_line_over", "long".to_string(), pad(257), 1),
	];
	for (name, uid, trigger, expected) in cases {
		let data = tempfile::tempdir().expect("tempdir");
		let root = account(data.path(), name);
		put(
			&root,
			"long.ics",
			&event(&uid, "20300101T100000Z", None, &trigger),
		);
		put(
			&root,
			"good.ics",
			&event("good", "20300101T100000Z", None, "TRIGGER:-PT15M"),
		);
		let sent = sink();
		scan(&root, name, "20300101T095000Z", false, &sent);
		assert_eq!(sent.borrow().len(), expected, "{name}");
	}
}

#[test]
fn a_trigger_rewritten_or_repeated_in_another_form_sends_one_email() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "d_meaning");
	let write = |trigger: &str| {
		let ics = event("one", "20300101T100000Z", None, trigger);
		put(&root, "one.ics", &ics);
	};
	let sent = sink();
	write("TRIGGER:-PT900S");
	scan(&root, "d_meaning", "20300101T094500Z", false, &sent);
	write("TRIGGER:-PT15M");
	scan(&root, "d_meaning", "20300101T094600Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	// Two alarms of one event with the same meaning.
	let both = "TRIGGER:-PT600S\r\nEND:VALARM\r\nBEGIN:VALARM\r\n\
	            ACTION:EMAIL\r\nTRIGGER:-PT10M";
	write(both);
	scan(&root, "d_meaning", "20300101T095000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
}

//! The read of a whole message stays within its limits on a hostile message.

use super::*;

#[test]
fn a_hostile_message_is_read_within_its_limits() {
	// More parts than the walk follows, each with its own host.
	let mut many_parts =
		b"Subject: hi\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n".to_vec();
	for i in 0..12_000 {
		many_parts.extend_from_slice(
			format!("--b\r\nContent-Type: text/plain\r\n\r\nhttp://h{i}.example/\r\n").as_bytes(),
		);
	}
	many_parts.extend_from_slice(b"--b--\r\n");
	let read = message_hosts(&many_parts, DEFAULT_HOST_CAP);
	assert!(
		read.incomplete,
		"a message past the part limit is read in part"
	);
	assert_eq!(read.hosts.len(), DEFAULT_HOST_CAP, "the host cap holds");

	// One text part larger than the decoded budget.
	let mut long_text = b"Subject: hi\r\nContent-Type: text/plain\r\n\r\n".to_vec();
	long_text.extend_from_slice("a ".repeat(600 * 1024).as_bytes());
	long_text.extend_from_slice(b"http://late.example/\r\n");
	let read = message_hosts(&long_text, DEFAULT_HOST_CAP);
	assert!(
		read.incomplete,
		"a part past the decoded budget is read in part"
	);
	assert!(read.hosts.len() <= DEFAULT_HOST_CAP);
}

#[test]
fn a_walk_that_stops_early_is_read_in_part() {
	// More parts than the walk follows, all with one host: the host cap cannot
	// be what marks the read incomplete.
	let mut many_parts =
		b"Subject: hi\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n".to_vec();
	for _ in 0..12_000 {
		many_parts
			.extend_from_slice(b"--b\r\nContent-Type: text/plain\r\n\r\nhttp://same.example/\r\n");
	}
	many_parts.extend_from_slice(b"--b--\r\n");
	let read = message_hosts(&many_parts, DEFAULT_HOST_CAP);
	assert_eq!(read.hosts.len(), 1, "the one host is read once");
	assert!(
		read.incomplete,
		"a walk that stops early is read in part, whatever the hosts"
	);
}

#[test]
fn a_host_in_a_text_part_and_in_an_html_part_is_listed_once() {
	let message = b"Subject: hi\r\nContent-Type: multipart/alternative; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhttp://a.example/\r\n--b\r\nContent-Type: text/html\r\n\r\n<a href=\"http://a.example/\">x</a>\r\n--b--\r\n";
	let read = message_hosts(message, 2);
	assert_eq!(read.hosts, vec!["a.example".to_string()]);
	assert!(!read.incomplete);
}

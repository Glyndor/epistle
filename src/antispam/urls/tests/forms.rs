//! The forms a host takes in a message: encoded parts, character references,
//! UTF-16 text, and the host cap at its edge.

use super::*;

fn text_message(content_type: &str, body: &[u8]) -> Vec<u8> {
	let mut raw = format!("Subject: hi\r\nContent-Type: {content_type}\r\n\r\n").into_bytes();
	raw.extend_from_slice(body);
	raw
}

#[test]
fn a_base64_text_part_is_read_decoded() {
	let raw = b"Subject: hi\r\nContent-Type: text/plain\r\n\
Content-Transfer-Encoding: base64\r\n\r\naHR0cDovL2V4YW1wbGUuY29tLw==\r\n";
	let read = message_hosts(raw, DEFAULT_HOST_CAP);
	assert_eq!(read.hosts, vec!["example.com".to_string()]);
	assert!(!read.incomplete);
	assert!(
		extract_hosts(raw, DEFAULT_HOST_CAP).is_empty(),
		"the raw base64 text holds no host of its own"
	);
}

#[test]
fn a_decimal_character_reference_in_a_link_is_read() {
	let raw = text_message(
		"text/html",
		b"<a href=\"https://example&#46;com/\">x</a>\r\n",
	);
	let read = message_hosts(&raw, DEFAULT_HOST_CAP);
	assert_eq!(read.hosts, vec!["example.com".to_string()]);
}

#[test]
fn a_hex_character_reference_in_a_scheme_is_read() {
	let raw = text_message(
		"text/html",
		b"<a href=\"http&#x3A;//ref.example/\">x</a>\r\n",
	);
	let read = message_hosts(&raw, DEFAULT_HOST_CAP);
	assert_eq!(read.hosts, vec!["ref.example".to_string()]);
}

#[test]
fn a_character_reference_without_its_semicolon_is_not_read() {
	let raw = text_message("text/html", b"<a href=\"http&#x3A//x.example/\">x</a>\r\n");
	let read = message_hosts(&raw, DEFAULT_HOST_CAP);
	assert!(read.hosts.is_empty(), "{:?}", read.hosts);
}

#[test]
fn a_character_reference_longer_than_the_limit_is_not_read() {
	// `&#x`, 30 zeros, `3A;`: the `;` lies past the 32-character window.
	let long = format!(
		"<a href=\"http&#x{}3A;//long.example/\">x</a>\r\n",
		"0".repeat(30)
	);
	let read = message_hosts(
		&text_message("text/html", long.as_bytes()),
		DEFAULT_HOST_CAP,
	);
	assert!(read.hosts.is_empty(), "{:?}", read.hosts);

	// The same with 26 zeros lies inside the window: a positive control.
	let short = format!(
		"<a href=\"http&#x{}3A;//long.example/\">x</a>\r\n",
		"0".repeat(26)
	);
	let read = message_hosts(
		&text_message("text/html", short.as_bytes()),
		DEFAULT_HOST_CAP,
	);
	assert_eq!(read.hosts, vec!["long.example".to_string()]);
}

#[test]
fn utf16_text_is_read_in_both_byte_orders() {
	let text = "http://u16.example/";
	let mut little = Vec::new();
	let mut big = Vec::new();
	for unit in text.encode_utf16() {
		little.extend_from_slice(&unit.to_le_bytes());
		big.extend_from_slice(&unit.to_be_bytes());
	}
	for body in [little, big] {
		let read = message_hosts(&text_message("text/plain", &body), DEFAULT_HOST_CAP);
		assert_eq!(read.hosts, vec!["u16.example".to_string()]);
		assert!(!read.incomplete);
	}
}

#[test]
fn the_host_cap_is_exact_at_its_edge() {
	let two = text_message("text/plain", b"http://a.example/ http://b.example/\r\n");
	let read = message_hosts(&two, 2);
	assert_eq!(read.hosts.len(), 2);
	assert!(!read.incomplete, "exactly the cap, nothing left out");

	let one = text_message("text/plain", b"http://a.example/\r\n");
	let read = message_hosts(&one, 2);
	assert_eq!(read.hosts.len(), 1);
	assert!(!read.incomplete);

	let three = text_message(
		"text/plain",
		b"http://a.example/ http://b.example/ http://c.example/\r\n",
	);
	let read = message_hosts(&three, 2);
	assert_eq!(read.hosts.len(), 2);
	assert!(read.incomplete, "a host beyond the cap is left out");
}

#[test]
fn a_text_part_cut_at_the_scan_budget_is_read_as_raw_too() {
	// 64 KiB, then a host, then 240 KiB: 304 KiB of text, past the 256 KiB budget.
	let mut body = b"\r\n".to_vec();
	body.extend(std::iter::repeat_n(b'a', 64 * 1024));
	body.extend_from_slice(b"\r\nhttp://spam.example/\r\n");
	body.extend(std::iter::repeat_n(b'a', 240 * 1024));
	let read = message_hosts(&text_message("text/plain", &body), DEFAULT_HOST_CAP);
	assert!(
		read.hosts.contains(&"spam.example".to_string()),
		"{:?}",
		read.hosts
	);
	assert!(read.incomplete, "the part was cut short");
}

#[test]
fn a_zero_cap_reads_no_host_and_says_the_read_is_incomplete() {
	let read = message_hosts(
		&text_message("text/plain", b"http://a.example/ http://b.example/"),
		0,
	);
	assert!(read.hosts.is_empty(), "{:?}", read.hosts);
	assert!(read.incomplete);
}

#[test]
fn text_that_is_already_decoded_is_not_unfolded_a_second_time() {
	let hosts = text_hosts(b"see https://ex=\r\nample.com/", DEFAULT_HOST_CAP);
	assert!(!hosts.iter().any(|h| h == "example.com"), "{hosts:?}");
}

//! BAD response line ending cases.

use super::*;

#[test]
fn detects_bad_response_line_endings() {
	let cases = [
		(b"a1 BAD x\r\n".as_slice(), true),
		(b"a1 BAD x\n".as_slice(), true),
		(b"a1 OK x\n".as_slice(), false),
		(b"".as_slice(), false),
		(b"a1 OK x\r\na2 BAD x\r\n".as_slice(), true),
		(b"a1 BAD x\r\na2 OK x\r\n".as_slice(), false),
		(b"a1 OK BAD x\r\n".as_slice(), false),
	];

	for (reply, expected) in cases {
		assert_eq!(is_bad_response(reply), expected, "reply: {reply:?}");
	}
}

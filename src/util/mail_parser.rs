//! Adapt mail-parser 1.0 to the server's defensive reading of MIME and headers.
//!
//! BINARY must still reject bad transfer encodings, and JMAP must retain
//! the original octets when decoding fails. Encoding::decode in 1.0 is
//! deliberately best-effort and cannot implement either contract.

use std::borrow::Cow;

/// The most parts one message is parsed into, for every reader that builds a
/// MIME tree. The parser stops at the last part it reaches and that part
/// holds the rest of the message, so no octet is lost, and a message of
/// millions of empty parts costs at most this many nodes.
pub(crate) const MAX_PARTS: usize = 10_000;

/// A value made only of decode replacements is not a charset declaration.
/// 1.0 emits it for an extended parameter's incomplete UTF-16 payload; the
/// declaration itself is recovered separately from the original bytes.
/// Keep every other candidate, including obfuscated UTF-16 names: the text
/// scanner deliberately accepts more than the MIME charset label grammar.
pub(crate) fn is_charset_label(label: &str) -> bool {
	label.chars().any(|ch| ch != '\u{fffd}')
}

/// Keep the conservative trust policy for readers that ignore leading colons.
/// mail-parser 1.0 preserves them in unknown names instead of folding them.
pub(crate) fn trust_header_name(name: &str) -> &str {
	name.trim_start_matches(|ch: char| ch == ':' || ch.is_ascii_whitespace())
}

/// The standalone base64 decoder's 0.11.9 behavior, including unpadded
/// final groups, whitespace, repeated padding and its 0xff stop byte.
pub(crate) fn base64_decode(bytes: &[u8]) -> Option<Vec<u8>> {
	let mut out = Vec::with_capacity(bytes.len().div_ceil(4) * 3);
	let mut chunk = 0u32;
	let mut count = 0;
	for byte in bytes.iter().copied().chain(std::iter::once(0xff)) {
		let value = match byte {
			b'A'..=b'Z' => byte - b'A',
			b'a'..=b'z' => byte - b'a' + 26,
			b'0'..=b'9' => byte - b'0' + 52,
			b'+' => 62,
			b'/' => 63,
			b' ' | b'\t' | b'\r' | b'\n' => continue,
			b'=' | 0xff => {
				match count {
					2 => out.push((chunk >> 4) as u8),
					3 => out.extend_from_slice(&[(chunk >> 10) as u8, (chunk >> 2) as u8]),
					_ => {}
				}
				count = 0;
				if byte == 0xff {
					break;
				}
				continue;
			}
			_ => return None,
		};
		chunk = (chunk << 6) | u32::from(value);
		count = (count + 1) & 3;
		if count == 0 {
			out.extend_from_slice(&chunk.to_be_bytes()[1..]);
		}
	}
	Some(out)
}

/// Preserve 0.11.9's failure on invalid escapes and its treatment of
/// trailing whitespace and line endings. The 1.0 codec keeps invalid
/// escapes verbatim and removes whitespace at EOF instead.
pub(crate) fn quoted_printable_decode(bytes: &[u8]) -> Option<Vec<u8>> {
	// State machine adapted from mail-parser 0.11.9, Stalwart Labs LLC,
	// distributed under Apache-2.0 OR MIT.
	#[derive(Clone, Copy, PartialEq)]
	enum State {
		Text,
		Equals,
		Hex(u8),
	}
	let mut out = Vec::with_capacity(bytes.len());
	let mut state = State::Text;
	let mut whitespace = 0;
	let mut newline = b"\n".as_slice();
	for &byte in bytes {
		match byte {
			b'=' => {
				if state != State::Text {
					return None;
				}
				state = State::Equals;
			}
			b'\n' => {
				if state == State::Equals {
					state = State::Text;
				} else {
					out.truncate(out.len() - whitespace);
					out.extend_from_slice(newline);
				}
				whitespace = 0;
			}
			b'\r' => newline = b"\r\n",
			_ => match state {
				State::Text => {
					whitespace = if byte.is_ascii_whitespace() {
						whitespace + 1
					} else {
						0
					};
					out.push(byte);
				}
				State::Equals => {
					if let Some(hex) = hex(byte) {
						state = State::Hex(hex);
					} else if !byte.is_ascii_whitespace() {
						return None;
					}
				}
				State::Hex(high) => {
					out.push((high << 4) | hex(byte)?);
					state = State::Text;
					whitespace = 0;
				}
			},
		}
	}
	Some(out)
}

fn hex(byte: u8) -> Option<u8> {
	match byte {
		b'0'..=b'9' => Some(byte - b'0'),
		b'A'..=b'F' => Some(byte - b'A' + 10),
		b'a'..=b'f' => Some(byte - b'a' + 10),
		_ => None,
	}
}

/// A line of a flowed text, as the rules of RFC 3676 read it.
struct Line<'a> {
	/// The quote marks of the line and the space that follows them, as they
	/// are shown.
	prefix: &'a [u8],
	/// The line without the prefix and without the space that was stuffed.
	content: &'a [u8],
	/// How many quote marks the line has.
	depth: usize,
	/// The line ends in a space and is not the separator of a signature.
	flowed: bool,
	/// The line is the `-- ` that separates a signature.
	separator: bool,
}

/// Unfold RFC 3676 `format=flowed` text.
///
/// `text` is the body of a part as it comes out of the transfer decoding,
/// and `params` the parameters of the part's `Content-Type`. A part that
/// does not declare `format=flowed` is returned as it is.
///
/// The soft line breaks of a flowed part are joined, so a word the sender
/// split across two lines is one word again. The space that marks the break
/// is deleted when the part declares `delsp=yes` and kept otherwise, the
/// space a sender stuffed at the start of a line is removed, and the `-- `
/// that separates a signature is kept, with the signature that follows it.
pub fn unfold_flowed<'a, 'p, I>(text: &'a [u8], params: I) -> Cow<'a, [u8]>
where
	I: IntoIterator<Item = (&'p str, &'p str)>,
{
	let mut format = None;
	let mut delsp = None;
	for (name, value) in params {
		if name.eq_ignore_ascii_case("format") {
			if format.is_none() {
				format = Some(value);
			}
		} else if name.eq_ignore_ascii_case("delsp") && delsp.is_none() {
			delsp = Some(value);
		}
	}
	if !format.is_some_and(|value| parameter(value).eq_ignore_ascii_case("flowed")) {
		return Cow::Borrowed(text);
	}
	// A text whose bytes are not lines (UTF-16, UTF-32) is not read as
	// lines: it is left as it is.
	if text.contains(&0) {
		return Cow::Borrowed(text);
	}
	let delsp = delsp.is_some_and(|value| parameter(value).eq_ignore_ascii_case("yes"));
	Cow::Owned(unflow(text, delsp))
}

/// The value of a parameter, without the quotes and the spaces around it.
fn parameter(value: &str) -> &str {
	value.trim_matches(|c: char| c == '"' || c == ' ' || c == '\t')
}

/// Join the soft line breaks of a flowed text.
fn unflow(text: &[u8], delsp: bool) -> Vec<u8> {
	let mut out = Vec::with_capacity(text.len());
	let mut lines = text.split_inclusive(|&byte| byte == b'\n').peekable();
	// Whether the line that comes continues the line before it.
	let mut joined = false;
	while let Some(line) = lines.next() {
		let (body, ending) = split_ending(line);
		let read = read_line(body);
		if read.separator {
			// The separator is a hard break and is never joined. The lines
			// after it are still read, or a sender could switch unfolding off
			// for a whole message with one line.
			out.extend_from_slice(line);
			joined = false;
			continue;
		}
		// The space that marks the break is deleted when the part says so;
		// the other spaces are part of the text.
		let content = if read.flowed && delsp {
			&read.content[..read.content.len() - 1]
		} else {
			read.content
		};
		// The line that comes continues this one when this one is flowed and
		// the next one is quoted the same way.
		let soft = read.flowed
			&& lines.peek().is_some_and(|next| {
				let next = read_line(split_ending(next).0);
				!next.separator && next.depth == read.depth
			});
		if !joined {
			// The line continues the one before: it has no quote marks of its
			// own.
			out.extend_from_slice(read.prefix);
		}
		out.extend_from_slice(content);
		if !soft {
			// The line break of a soft break is not part of the text.
			out.extend_from_slice(ending);
		}
		joined = soft;
	}
	out
}

/// The line without its line break, and the line break itself.
fn split_ending(line: &[u8]) -> (&[u8], &[u8]) {
	match line.strip_suffix(b"\n") {
		Some(head) => match head.strip_suffix(b"\r") {
			Some(body) => (body, &line[body.len()..]),
			None => (head, &line[head.len()..]),
		},
		None => (line, &line[line.len()..]),
	}
}

/// What a line says, once its quote marks and its stuffing are read.
fn read_line(body: &[u8]) -> Line<'_> {
	let depth = body.iter().take_while(|&&byte| byte == b'>').count();
	let rest = &body[depth..];
	let (prefix, content) = if depth > 0 {
		// The space that follows the quote marks is the one the sender wrote
		// between the quote and the text: it is shown as it is.
		match rest.strip_prefix(b" ") {
			Some(tail) => (&body[..depth + 1], tail),
			None => (&body[..depth], rest),
		}
	} else {
		// A line that starts with a space was stuffed by the sender: the
		// space is an artifact of the wire, not part of the text.
		match rest.strip_prefix(b" ") {
			Some(tail) => (&body[..0], tail),
			None => (&body[..0], rest),
		}
	};
	let separator = content == b"-- ";
	Line {
		prefix,
		content,
		depth,
		flowed: !separator && content.last() == Some(&b' '),
		separator,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn charset_labels_keep_unknown_tokens_but_not_decoded_payload_damage() {
		for label in [
			"utf-16le",
			"utf-8",
			"x-unknown",
			"iso_8859-1:1987",
			"utf 16le",
			"utf\t16be",
			"utf-16\u{fffd}",
		] {
			assert!(is_charset_label(label), "{label:?}");
		}
		for label in ["", "\u{fffd}", "\u{fffd}\u{fffd}"] {
			assert!(!is_charset_label(label), "{label:?}");
		}
	}

	#[test]
	fn trust_names_fold_leaders_without_merging_distinct_names() {
		for name in [
			"Authentication-Results",
			":Authentication-Results",
			":: Authentication-Results",
		] {
			assert_eq!(trust_header_name(name), "Authentication-Results");
		}
		for name in ["X-Epistlefoo", "Authentication--Results", "X-Epistle\u{a0}"] {
			assert_eq!(trust_header_name(name), name);
		}
	}

	#[test]
	fn base64_keeps_the_old_success_and_failure_contract() {
		for (input, expected) in [
			(b"Zg".as_slice(), b"f".as_slice()),
			(b"Zm8", b"fo"),
			(b" Zm9v\r\n", b"foo"),
			(b"Zg====", b"f"),
			(b"Z", b""),
			(b"Zg\xffignored", b"f"),
		] {
			assert_eq!(base64_decode(input).as_deref(), Some(expected));
		}
		assert_eq!(base64_decode(b"Zm!9v"), None);
	}

	#[test]
	fn quoted_printable_keeps_failures_and_final_whitespace() {
		for (input, expected) in [
			(b"a=3Db=\r\nc".as_slice(), b"a=bc".as_slice()),
			(b"a \t\r\nb \t", b"a\r\nb \t"),
			(b"tail=", b"tail"),
			(b"tail=A", b"tail"),
		] {
			assert_eq!(quoted_printable_decode(input).as_deref(), Some(expected));
		}
		assert_eq!(quoted_printable_decode(b"a==b"), None);
		assert_eq!(quoted_printable_decode(b"a=XY"), None);
	}

	/// The text a flowed part shows, and the parameters it declares.
	fn unfold(text: &[u8], params: &[(&str, &str)]) -> String {
		String::from_utf8(unfold_flowed(text, params.iter().copied()).into_owned())
			.expect("the text is utf-8")
	}

	#[test]
	fn a_part_that_is_not_flowed_is_left_as_it_is() {
		let text = b"the word is bro\r\nken now\r\n";
		for params in [
			&[][..],
			&[("format", "fixed")][..],
			&[("format", "Flowedx")][..],
			&[("charset", "utf-8")][..],
		] {
			assert_eq!(unfold(text, params), "the word is bro\r\nken now\r\n");
		}
		// The name and the value of the parameter do not care about case.
		assert_eq!(unfold(b"a \r\nb\r\n", &[("FORMAT", "FLOWED")]), "a b\r\n");
	}

	#[test]
	fn a_flowed_part_joins_its_soft_breaks() {
		assert_eq!(
			unfold(
				b"the quick brown \r\nfox jumps\r\n",
				&[("format", "flowed")]
			),
			"the quick brown fox jumps\r\n"
		);
		// A line that does not end in a space is a hard break.
		assert_eq!(
			unfold(b"the quick brown\r\nfox jumps\r\n", &[("format", "flowed")]),
			"the quick brown\r\nfox jumps\r\n"
		);
		// The end of the body ends the paragraph too.
		assert_eq!(
			unfold(b"the quick brown ", &[("format", "flowed")]),
			"the quick brown "
		);
	}

	#[test]
	fn delsp_deletes_the_space_of_the_break() {
		// The sender split the word: the space that marks the break is not
		// part of the text.
		assert_eq!(
			unfold(
				b"the word is bro \r\nken now\r\n",
				&[("format", "flowed"), ("delsp", "yes")]
			),
			"the word is broken now\r\n"
		);
		// Without it, the space is kept and the words stay apart.
		for delsp in ["no", "", "maybe"] {
			assert_eq!(
				unfold(
					b"the word is bro \r\nken now\r\n",
					&[("format", "flowed"), ("delsp", delsp)]
				),
				"the word is bro ken now\r\n",
				"{delsp}"
			);
		}
	}

	#[test]
	fn the_space_a_sender_stuffed_is_removed() {
		assert_eq!(
			unfold(b" a stuffed line\r\n", &[("format", "flowed")]),
			"a stuffed line\r\n"
		);
		// The space of a quoted line is the one the sender wrote between the
		// quote and the text: it is shown as it is.
		assert_eq!(
			unfold(b"> a quoted line\r\n", &[("format", "flowed")]),
			"> a quoted line\r\n"
		);
	}

	#[test]
	fn a_change_of_quote_depth_ends_the_paragraph() {
		// Two lines quoted the same way are one line.
		assert_eq!(
			unfold(b"> quoted \r\n> more\r\n", &[("format", "flowed")]),
			"> quoted more\r\n"
		);
		// A line quoted another way is not joined with the one before it.
		assert_eq!(
			unfold(b"> quoted \r\nplain\r\n", &[("format", "flowed")]),
			"> quoted \r\nplain\r\n"
		);
		assert_eq!(
			unfold(b"> quoted \r\n>> deeper\r\n", &[("format", "flowed")]),
			"> quoted \r\n>> deeper\r\n"
		);
	}

	#[test]
	fn a_separator_does_not_switch_unfolding_off() {
		assert_eq!(
			&*unfold_flowed(
				b"-- \r\nbro \r\nken\r\n",
				[("format", "flowed"), ("delsp", "yes")],
			),
			b"-- \r\nbroken\r\n"
		);
	}

	#[test]
	fn the_separator_of_a_signature_is_kept() {
		assert_eq!(
			unfold(
				b"the text\r\n-- \r\nthe signature\r\n",
				&[("format", "flowed")]
			),
			"the text\r\n-- \r\nthe signature\r\n"
		);
		// The lines of the signature are unfolded like any other.
		assert_eq!(
			unfold(
				b"the text\r\n-- \r\nsig \r\nnature\r\n",
				&[("format", "flowed"), ("delsp", "yes")]
			),
			"the text\r\n-- \r\nsignature\r\n"
		);
		// A quoted separator is one too.
		assert_eq!(
			unfold(b"> -- \r\n> sig\r\n", &[("format", "flowed")]),
			"> -- \r\n> sig\r\n"
		);
	}
}

//! How the parts of a message are read into the window: what a person sees
//! when the bytes are not plain UTF-8.
//!
//! A text part in UTF-16 is a stream of letters with a zero byte between
//! them, and one in Latin-1 has a lone byte where an accented letter is; read
//! as UTF-8 the first has no word in it and the second is cut at every accent.
//! The part is read as UTF-8 as always, and, only when it is not valid UTF-8
//! or has zero bytes in it, again the way its bytes would be shown. The
//! headers are read as they are and, where they carry RFC 2047 encoded words,
//! decoded.

use mail_parser::{HeaderValue, MessageParser};
use unicode_normalization::UnicodeNormalization;

use super::{Reading, Window};
use crate::antispam::bayes::segment::{for_each_token, is_mark, is_unspaced, is_word, last_piece};

/// Most of a run of word characters that is held at once, in bytes. A longer
/// run of a script without spaces is cut into tokens as it goes; a longer word
/// of a spaced script is dropped, which does not clip the reading.
const MAX_RUN: usize = 4096;

/// Most combining marks kept after one character. Those past it are left out as
/// they are read, so they take no room in a run.
const MAX_MARKS: usize = 8;

/// Feed a decoded part to `window`: as UTF-8, and, when it is not plain UTF-8
/// text or a charset it declares says UTF-16, under each of the other readings
/// a client could use. A reading is added, never put in place of another: a
/// charset the part claims is the sender's word, and the bytes may be read
/// otherwise by the client.
pub(super) fn push_part<R: Reading>(window: &mut Window<R>, bytes: &[u8], charsets: &[String]) {
	window.push_bytes(bytes);
	// All of them are looked at, as the only ones that count are UTF-16 and
	// they are folded into at most two orders below.
	let declared: Vec<Option<bool>> = charsets
		.iter()
		.filter_map(|charset| declared_order(charset))
		.collect();
	let eight_bit = bytes.contains(&0) || std::str::from_utf8(bytes).is_err();
	if declared.is_empty() && !eight_bit {
		return;
	}
	// The orders to read as UTF-16: the one the bytes show, and each one a
	// charset names. A charset that names none means big endian (RFC 2781)
	// when the bytes show nothing either.
	let shown = utf16_order(bytes);
	let mut orders: Vec<bool> = shown.into_iter().collect();
	for order in declared {
		let little = order.unwrap_or(false);
		if (order.is_some() || shown.is_none()) && !orders.contains(&little) {
			orders.push(little);
		}
	}
	for little in orders {
		let units = bytes.as_chunks::<2>().0.iter().map(|&pair| {
			if little {
				u16::from_le_bytes(pair)
			} else {
				u16::from_be_bytes(pair)
			}
		});
		let chars = char::decode_utf16(units).map(|unit| unit.unwrap_or('\u{fffd}'));
		R::push_chars(window, chars, false);
	}
	if eight_bit {
		// Latin-1, which any other single-byte charset resembles closely
		// enough to give the same words each time. The words with no accent in
		// them were read already.
		R::push_chars(window, bytes.iter().map(|&byte| char::from(byte)), true);
	}
}

/// What a charset name says of UTF-16: `None` if it is not UTF-16, else the
/// order it names (`true` little endian), or `Some(None)` when it names none.
/// `unicode` is what Windows calls UTF-16 little endian and `unicodeFFFE` big.
fn declared_order(charset: &str) -> Option<Option<bool>> {
	let name: String = charset
		.chars()
		.filter(|c| !matches!(c, '-' | '_' | '"' | '\'' | ' ' | '\t'))
		.collect::<String>()
		.to_ascii_lowercase();
	match name.as_str() {
		"unicode" | "unicodefeff" => return Some(Some(true)),
		"unicodefffe" => return Some(Some(false)),
		_ => {}
	}
	let rest = name
		.strip_prefix("utf16")
		.or_else(|| name.strip_prefix("ucs2"))?;
	Some(match rest {
		"le" => Some(true),
		"be" => Some(false),
		_ => None,
	})
}

/// The byte order of `bytes` read as UTF-16, `true` for little endian, when
/// they look like UTF-16: they start with a byte order mark, or a quarter of
/// the units have a zero where the high byte of an ASCII letter would be.
fn utf16_order(bytes: &[u8]) -> Option<bool> {
	match bytes {
		[0xff, 0xfe, ..] => return Some(true),
		[0xfe, 0xff, ..] => return Some(false),
		_ => {}
	}
	let units = bytes.len() / 2;
	if units == 0 {
		return None;
	}
	let (mut low, mut high) = (0usize, 0usize);
	for pair in bytes.as_chunks::<2>().0 {
		low += usize::from(pair[0] == 0);
		high += usize::from(pair[1] == 0);
	}
	let enough = units.div_ceil(4);
	if high >= enough && high >= low {
		Some(true)
	} else if low >= enough {
		Some(false)
	} else {
		None
	}
}

/// The reading of version 2 and of the current tokeniser: the runs of word
/// characters of `bayes::segment`.
#[derive(Default)]
pub(super) struct Current;

impl Reading for Current {
	/// Split `chars` into runs of word characters, as [`Window::push_str`] does,
	/// and feed the tokens of each run to `window`; with `accented_only`, only the
	/// runs that have a character outside ASCII in them. Holds one run at a time.
	fn push_chars(
		window: &mut Window<Self>,
		chars: impl Iterator<Item = char>,
		accented_only: bool,
	) {
		let mut run = String::new();
		// Inside a word that was dropped for its length.
		let mut skipping = false;
		let mut accented = false;
		// Combining marks since the last character that is not one.
		let mut marks = 0;
		for c in chars.chain(std::iter::once(' ')) {
			if is_invisible(c) {
				// It joins the two halves of a word that the UTF-8 reading splits,
				// so the word is new even if it has no accent.
				accented = true;
				continue;
			}
			if is_word(c) {
				accented |= !c.is_ascii();
				// NFKC makes a combining mark of the halfwidth sound marks.
				let mark = is_mark(c) || matches!(c, '\u{ff9e}' | '\u{ff9f}');
				marks = if mark { marks + 1 } else { 0 };
				if marks > MAX_MARKS {
					continue;
				}
				if !skipping && run.len() + c.len_utf8() > MAX_RUN {
					skipping = !make_room(window, &mut run, accented || !accented_only);
				}
				skipping = skipping && (!is_unspaced(c) || is_mark(c));
				if !skipping {
					run.push(c);
				}
				continue;
			}
			if !run.is_empty() && (accented || !accented_only) {
				feed(window, &run);
			}
			run.clear();
			skipping = false;
			accented = false;
			marks = 0;
		}
	}
}

/// Feed the tokens of `text` to `window`.
fn feed(window: &mut Window<Current>, text: &str) {
	for_each_token(text, |token| {
		window.push_token(&token);
		true
	});
}

/// Make room in a run that is at its bound: what no later character can change
/// is cut into tokens now, if the run is one that is `read`, and the rest stays
/// in `run`. Of a script without spaces the last two characters stay, with their
/// marks, so that the pair across the seam is taken once. `false` if the rest is
/// still too long to hold and is dropped. `window` is told if it is of a script
/// without spaces; a word that long is no token, so dropping it loses none.
fn make_room(window: &mut Window<Current>, run: &mut String, read: bool) -> bool {
	let normal: String = run.nfkc().collect();
	let (piece, unspaced) = last_piece(&normal);
	let (mut done, mut keep) = (piece, piece);
	if unspaced {
		let mut bases = normal[piece..]
			.char_indices()
			.rev()
			.filter(|&(_, c)| !is_mark(c))
			.map(|(at, _)| piece + at);
		// With fewer than three there is no pair to take yet.
		if let (Some(last), Some(before), Some(_)) = (bases.next(), bases.next(), bases.next()) {
			(done, keep) = (last, before);
		}
	}
	if read {
		feed(window, &normal[..done]);
	}
	run.clear();
	// Half of the bound, so that each time there is as much again to read.
	if normal.len() - keep <= MAX_RUN / 2 {
		run.push_str(&normal[keep..]);
		return true;
	}
	window.cut |= read && unspaced;
	false
}

/// Whether `c` takes no room on the screen and is no break between words: a
/// zero width space or joiner, a soft hyphen, a byte order mark, a variation
/// selector, a tag character.
pub(crate) fn is_invisible(c: char) -> bool {
	matches!(
		c,
		'\u{00ad}'
			| '\u{034f}'
			| '\u{061c}'
			| '\u{115f}'..='\u{1160}'
			| '\u{17b4}'..='\u{17b5}'
			| '\u{180b}'..='\u{180f}'
			| '\u{200b}'..='\u{200f}'
			| '\u{202a}'..='\u{202e}'
			| '\u{2060}'..='\u{206f}'
			| '\u{3164}'
			| '\u{fe00}'..='\u{fe0f}'
			| '\u{feff}'
			| '\u{ffa0}'
			| '\u{e0000}'..='\u{e0fff}'
	)
}

/// Feed the header block to `window`: as it is, and, when it holds encoded
/// words, as a mail client shows it.
pub(super) fn push_header<R: Reading>(window: &mut Window<R>, block: &[u8]) {
	window.push_bytes(block);
	if !block.windows(2).any(|pair| pair == b"=?") {
		return;
	}
	let mut block = block.to_vec();
	block.extend_from_slice(b"\r\n");
	let Some(parsed) = MessageParser::new().parse_headers(&block) else {
		return;
	};
	for header in parsed.headers() {
		match header.value() {
			HeaderValue::Text(text) => window.push_str(text),
			HeaderValue::TextList(list) => list.iter().for_each(|text| window.push_str(text)),
			HeaderValue::Address(list) => {
				for (name, members) in list.groups() {
					if let Some(name) = name {
						window.push_str(name);
					}
					for addr in members {
						if let Some(name) = addr.name() {
							window.push_str(name);
						}
					}
				}
			}
			_ => {}
		}
	}
}

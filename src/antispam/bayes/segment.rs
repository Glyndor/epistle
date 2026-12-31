//! The tokens of a text, as the classifier counts them (version 2).
//!
//! The text is put into Unicode normalisation form NFKC and lowercased, then
//! cut into runs of word characters: letters, digits and the combining marks
//! that belong to them, which stay with the character before them. A run is
//! cut again where its script changes between scripts that put spaces between
//! words and scripts that do not. A run of a spaced script is one token when it
//! is 2 to 30 bytes long, as it always was; a combining mark that NFKC leaves
//! over a letter of it, making no letter of its own, is taken out before the
//! word is measured. A run of a script without spaces
//! (Han, Hiragana, Katakana, Thai, Lao, Khmer, Myanmar) gives its overlapping
//! pairs of characters, each of 30 bytes at most; a single Han character is a
//! token of its own, a single character of another of those scripts is none.
//! No dictionary and no word list is consulted.
//!
//! The ranges below are the scripts named here and the marks of them, written
//! out by hand: the tree has no word-segmentation table. They do not cover
//! Devanagari, Arabic, Hebrew or the other scripts with marks, whose marks still
//! cut a word as they always did.

use unicode_normalization::UnicodeNormalization;

/// Shortest token, in bytes.
pub(crate) const MIN_TOKEN_LEN: usize = 2;
/// Longest token, in bytes.
pub(crate) const MAX_TOKEN_LEN: usize = 30;

/// Han ideographs, radicals and the iteration marks of the CJK blocks.
const HAN: &[(u32, u32)] = &[
	(0x2E80, 0x2FDF),
	(0x3005, 0x3005),
	(0x3007, 0x3007),
	(0x3021, 0x3029),
	(0x3038, 0x303B),
	(0x3400, 0x4DBF),
	(0x4E00, 0x9FFF),
	(0xF900, 0xFAFF),
	(0x20000, 0x3134F),
];

/// Hiragana, Katakana and the halfwidth Katakana.
const KANA: &[(u32, u32)] = &[
	(0x3041, 0x309F),
	(0x30A0, 0x30FF),
	(0x31F0, 0x31FF),
	(0xFF66, 0xFF9D),
];

/// Thai, Lao, Khmer and Myanmar.
const SOUTH_EAST_ASIAN: &[(u32, u32)] = &[
	(0x0E01, 0x0E5B),
	(0x0E81, 0x0EDF),
	(0x1780, 0x17FF),
	(0x1000, 0x109F),
];

/// Combining marks: the general blocks, and the marks of the scripts above.
const MARKS: &[(u32, u32)] = &[
	(0x0300, 0x036F),
	(0x1AB0, 0x1AFF),
	(0x1DC0, 0x1DFF),
	(0x20D0, 0x20FF),
	(0xFE20, 0xFE2F),
	(0x0E31, 0x0E31),
	(0x0E34, 0x0E3A),
	(0x0E47, 0x0E4E),
	(0x0EB1, 0x0EB1),
	(0x0EB4, 0x0EBC),
	(0x0EC8, 0x0ECD),
	(0x17B4, 0x17D3),
	(0x17DD, 0x17DD),
	(0x102B, 0x103E),
	(0x1056, 0x1059),
	(0x105E, 0x1060),
	(0x1062, 0x1064),
	(0x1067, 0x106D),
	(0x1071, 0x1074),
	(0x1082, 0x108D),
	(0x108F, 0x108F),
	(0x109A, 0x109D),
	(0x3099, 0x309A),
];

fn in_ranges(c: char, ranges: &[(u32, u32)]) -> bool {
	let code = u32::from(c);
	ranges
		.iter()
		.any(|&(low, high)| (low..=high).contains(&code))
}

/// Whether `c` belongs inside a word: a letter, a digit or a combining mark.
pub(crate) fn is_word(c: char) -> bool {
	c.is_alphanumeric() || is_mark(c)
}

/// Whether `c` is a combining mark, which stays with the character before it.
pub(crate) fn is_mark(c: char) -> bool {
	in_ranges(c, MARKS)
}

fn is_han(c: char) -> bool {
	in_ranges(c, HAN)
}

/// Whether `c` belongs to a script that puts no spaces between words.
pub(crate) fn is_unspaced(c: char) -> bool {
	is_han(c) || in_ranges(c, KANA) || in_ranges(c, SOUTH_EAST_ASIAN)
}

/// How a run of word characters is cut into tokens.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
	/// Words are separated by spaces: the run is one token.
	Spaced,
	/// Words are not separated: the run gives its pairs of characters.
	Unspaced,
}

/// The class a character sets, or `None` when it takes the class of the run
/// around it: a mark, a digit or any character that belongs to no script.
fn class_of(c: char) -> Option<Class> {
	if is_mark(c) {
		None
	} else if is_unspaced(c) {
		Some(Class::Unspaced)
	} else if c.is_alphabetic() {
		Some(Class::Spaced)
	} else {
		None
	}
}

/// Calls `emit` with each token of `text`, in order of appearance, until it
/// returns `false`. The tokens are lowercase and may repeat.
pub(crate) fn for_each_token(text: &str, mut emit: impl FnMut(String) -> bool) {
	let normal: String = text.nfkc().collect::<String>().to_lowercase();
	for run in normal.split(|c: char| !is_word(c)) {
		let more = each_script_run(run, &mut |class, part| match class {
			Class::Spaced => {
				let word: String = part.chars().filter(|&c| !is_mark(c)).collect();
				!(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&word.len()) || emit(word)
			}
			Class::Unspaced => unspaced(part, &mut emit),
		});
		if !more {
			return;
		}
	}
}

/// Where the last piece of one script class of `run` starts, and whether it is
/// of a script without spaces.
pub(crate) fn last_piece(run: &str) -> (usize, bool) {
	let from = run
		.char_indices()
		.rev()
		.find(|&(_, c)| !is_word(c))
		.map_or(0, |(at, c)| at + c.len_utf8());
	let mut last = (run.len(), false);
	each_script_run(&run[from..], &mut |class, part| {
		last = (run.len() - part.len(), class == Class::Unspaced);
		true
	});
	last
}

/// Calls `f` with each piece of `run` that one script class covers, in order.
/// `false` as soon as `f` returns `false`.
fn each_script_run(run: &str, f: &mut impl FnMut(Class, &str) -> bool) -> bool {
	let mut start = 0;
	let mut class = Class::Spaced;
	for (at, c) in run.char_indices() {
		let Some(next) = class_of(c) else {
			continue;
		};
		if next != class {
			if at > start && !f(class, &run[start..at]) {
				return false;
			}
			start = at;
			class = next;
		}
	}
	f(class, &run[start..])
}

/// The tokens of a piece of a script without spaces: its overlapping pairs of
/// characters, and the one character of a single Han character. Marks take
/// no part of their own: each pair starts at a character that is not a mark.
fn unspaced(part: &str, emit: &mut impl FnMut(String) -> bool) -> bool {
	let single = part.chars().filter(|&c| !is_mark(c)).nth(1).is_none();
	if single {
		let han = part.chars().next().is_some_and(is_han);
		return !han || part.len() > MAX_TOKEN_LEN || emit(part.to_string());
	}
	let mut starts = part
		.char_indices()
		.filter(|&(_, c)| !is_mark(c))
		.map(|(at, _)| at)
		.chain(std::iter::once(part.len()));
	let (Some(mut first), Some(mut second)) = (starts.next(), starts.next()) else {
		return true;
	};
	for third in starts {
		let pair = &part[first..third];
		if pair.len() <= MAX_TOKEN_LEN && !emit(pair.to_string()) {
			return false;
		}
		first = second;
		second = third;
	}
	true
}

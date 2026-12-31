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

/// Whether `c` belongs inside a word: a letter, a digit or a combining mark.
pub(crate) fn is_word(c: char) -> bool {
	c.is_alphanumeric() || is_mark(c)
}

/// Whether `c` is a combining mark, which stays with the character before it:
/// one of the general blocks, or a mark of the scripts without spaces.
///
/// This and the two tests below run for every character of a message, so each
/// is a `match`, which costs a few comparisons even in an unoptimised build.
pub(crate) fn is_mark(c: char) -> bool {
	matches!(
		c,
		'\u{0300}'..='\u{036f}'
			| '\u{1ab0}'..='\u{1aff}'
			| '\u{1dc0}'..='\u{1dff}'
			| '\u{20d0}'..='\u{20ff}'
			| '\u{fe20}'..='\u{fe2f}'
			| '\u{0e31}'
			| '\u{0e34}'..='\u{0e3a}'
			| '\u{0e47}'..='\u{0e4e}'
			| '\u{0eb1}'
			| '\u{0eb4}'..='\u{0ebc}'
			| '\u{0ec8}'..='\u{0ecd}'
			| '\u{17b4}'..='\u{17d3}'
			| '\u{17dd}'
			| '\u{102b}'..='\u{103e}'
			| '\u{1056}'..='\u{1059}'
			| '\u{105e}'..='\u{1060}'
			| '\u{1062}'..='\u{1064}'
			| '\u{1067}'..='\u{106d}'
			| '\u{1071}'..='\u{1074}'
			| '\u{1082}'..='\u{108d}'
			| '\u{108f}'
			| '\u{109a}'..='\u{109d}'
			| '\u{3099}'..='\u{309a}'
	)
}

/// Han ideographs, radicals and the iteration marks of the CJK blocks.
fn is_han(c: char) -> bool {
	matches!(
		c,
		'\u{2e80}'..='\u{2fdf}'
			| '\u{3005}'
			| '\u{3007}'
			| '\u{3021}'..='\u{3029}'
			| '\u{3038}'..='\u{303b}'
			| '\u{3400}'..='\u{4dbf}'
			| '\u{4e00}'..='\u{9fff}'
			| '\u{f900}'..='\u{faff}'
			| '\u{20000}'..='\u{3134f}'
	)
}

/// Whether `c` belongs to a script that puts no spaces between words: Han,
/// Hiragana, Katakana and the halfwidth Katakana, Thai, Lao, Khmer, Myanmar.
pub(crate) fn is_unspaced(c: char) -> bool {
	is_han(c)
		|| matches!(
			c,
			'\u{3041}'..='\u{309f}'
				| '\u{30a0}'..='\u{30ff}'
				| '\u{31f0}'..='\u{31ff}'
				| '\u{ff66}'..='\u{ff9d}'
				| '\u{0e01}'..='\u{0e5b}'
				| '\u{0e81}'..='\u{0edf}'
				| '\u{1780}'..='\u{17ff}'
				| '\u{1000}'..='\u{109f}'
		)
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

use super::*;
use crate::antispam::scoring_text::reading_v1::tokenize_v1;

#[test]
fn a_han_run_gives_its_overlapping_pairs() {
	assert_eq!(tokenize("日本語"), ["日本", "本語"]);
}

#[test]
fn a_single_han_character_is_a_token_of_its_own() {
	assert_eq!(tokenize("我"), ["我"]);
}

#[test]
fn a_single_character_of_another_unspaced_script_is_no_token() {
	assert!(tokenize("ก").is_empty());
	assert!(tokenize("か").is_empty());
}

#[test]
fn a_hiragana_run_gives_its_overlapping_pairs() {
	assert_eq!(tokenize("ありがとう"), ["あり", "りが", "がと", "とう"]);
}

#[test]
fn a_katakana_run_gives_its_overlapping_pairs() {
	assert_eq!(tokenize("カタカナ"), ["カタ", "タカ", "カナ"]);
}

#[test]
fn a_thai_run_keeps_each_vowel_sign_with_its_consonant() {
	assert_eq!(tokenize("สวัสดี"), ["สวั", "วัส", "สดี"]);
}

#[test]
fn lao_khmer_and_myanmar_runs_give_pairs_of_their_characters() {
	for text in ["ສະບາຍດີ", "សួស្តី", "မြန်မာ"] {
		let tokens = tokenize(text);
		assert!(!tokens.is_empty(), "{text}");
		assert!(
			tokens
				.iter()
				.all(|t| t.chars().count() >= 2 && text.contains(t.as_str())),
			"{tokens:?}"
		);
	}
}

#[test]
fn mixed_text_is_cut_where_the_script_changes() {
	assert_eq!(tokenize("abc日本語"), ["abc", "日本", "本語"]);
	assert_eq!(tokenize("日本語abc"), ["日本", "本語", "abc"]);
}

#[test]
fn a_combining_mark_stays_with_its_base_character() {
	assert_eq!(tokenize("cafe\u{301}s"), ["cafés"]);
}

#[test]
fn compatibility_forms_are_normalised_before_splitting() {
	assert_eq!(tokenize("ﬁne"), ["fine"]);
}

#[test]
fn a_latin_run_longer_than_a_token_is_still_dropped() {
	assert!(tokenize(&"a".repeat(31)).is_empty());
	assert_eq!(tokenize(&"b".repeat(30)).len(), 1);
}

#[test]
fn latin_text_gives_the_tokens_of_version_one() {
	let corpus = [
		"Hello hello WORLD a verylongtokenthatexceedsthirtycharacterslimit!! 42",
		"Café crème, naïve résumé: déjà vu; Ångström ÅLESUND Łódź.",
		"Subject: Meeting notes\r\nfrom: a@example.org; re: 2026-12-26 — ok?",
		"mañana está listo — año nuevo; façade coöperate Straße",
		"x y zz ab-cd a_b 1,000.00 $99 e-mail",
		"https://example.com/path?q=1&r=two ABC123 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	];
	for text in corpus {
		assert_eq!(tokenize(text), tokenize_v1(text), "{text}");
	}
}

#[test]
fn a_mark_that_makes_no_accented_letter_is_left_out_of_a_spaced_word() {
	let struck: String = "viagra".chars().flat_map(|c| [c, '\u{336}']).collect();
	assert_eq!(tokenize(&struck), ["viagra"]);
	let over: String = "ganhe".chars().flat_map(|c| [c, '\u{20d2}']).collect();
	assert_eq!(tokenize(&over), ["ganhe"]);
}

#[test]
fn the_length_of_a_spaced_word_is_measured_without_those_marks() {
	let struck: String = "a"
		.repeat(30)
		.chars()
		.flat_map(|c| [c, '\u{336}'])
		.collect();
	assert_eq!(tokenize(&struck), ["a".repeat(30)]);
	assert!(tokenize("a\u{336}").is_empty());
}

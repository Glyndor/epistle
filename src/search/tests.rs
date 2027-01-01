mod pace;
mod waiting;

use super::*;

use std::path::{Path, PathBuf};
use std::time::Duration;

use uuid::Uuid;

pub(super) fn crypto() -> MessageCrypto {
	MessageCrypto::for_test(&crate::test_support::fixtures::bytes::<32>())
}

fn id(n: u128) -> MessageKey {
	Uuid::from_u128(n)
}

fn far() -> Instant {
	Instant::now() + Duration::from_secs(60)
}

/// Turn the index on and mark the directory as built, as a finished rebuild does.
fn ready(root: &Path) {
	set_enabled(true);
	segments::set_marker(root, segments::INITIALISED).expect("built marker");
}

fn keying(crypto: &MessageCrypto, binding: &str) -> Keying {
	Keying::for_binding(crypto, "alice", binding).expect("keying")
}

fn put(root: &Path, crypto: &MessageCrypto, binding: &str, entries: &[Entry<'_>]) {
	write_at(root, &keying(crypto, binding), crypto, entries).expect("write");
}

fn open(root: &Path, crypto: &MessageCrypto, binding: &str) -> Option<Index> {
	open_at(root, keying(crypto, binding), crypto.clone()).expect("open")
}

fn search(
	root: &Path,
	crypto: &MessageCrypto,
	binding: &str,
	needle: &str,
) -> Option<Vec<MessageKey>> {
	open(root, crypto, binding)
		.expect("index present")
		.candidates(&fold(needle), far(), 100_000)
		.expect("candidates")
}

fn segment_file(root: &Path) -> PathBuf {
	root.join(segments::DIR_NAME).join("segment-00000000.seg")
}

const BINDING: &str = "00000000-0000-7000-8000-000000000001";

#[test]
fn fold_drops_marks_and_case_and_full_width_forms() {
	assert_eq!(fold("Résumé"), "resume");
	assert_eq!(fold("ＡＢＣ"), "abc");
	assert_eq!(fold("a \t\n b"), "a b");
}

#[test]
fn a_german_word_with_umlaut_is_found_by_its_folded_needle() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "Der Straßenbau in München",
		}],
	);
	let hits = search(dir.path(), &crypto, BINDING, "münchen").expect("indexed");
	assert!(hits.contains(&id(1)));
}

#[test]
fn a_two_character_needle_returns_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "ab cd",
		}],
	);
	assert_eq!(search(dir.path(), &crypto, BINDING, "ab"), None);
}

#[test]
fn a_three_character_japanese_needle_finds_its_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "東京都の天気予報",
		}],
	);
	let hits = search(dir.path(), &crypto, BINDING, "東京都").expect("indexed");
	assert!(hits.contains(&id(1)));
}

#[test]
fn a_search_that_runs_past_its_deadline_inside_a_segment_gives_up() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	let filler: Vec<String> = (0..5_000).map(|n| format!("filler text {n}")).collect();
	let mut entries: Vec<Entry<'_>> = filler
		.iter()
		.enumerate()
		.map(|(n, text)| Entry::Indexed {
			id: id(n as u128 + 1),
			text,
		})
		.collect();
	entries.push(Entry::Indexed {
		id: id(9_999_999),
		text: "invoice total",
	});
	put(dir.path(), &crypto, BINDING, &entries);
	// One segment holds all the records; the deadline passes while its records
	// are being read, after the check made before the segment was read.
	let soon = Instant::now() + Duration::from_millis(1);
	let found = open(dir.path(), &crypto, BINDING)
		.expect("index present")
		.candidates(&fold("invoice"), soon, 100_000)
		.expect("candidates");
	assert_eq!(found, None);
}

#[test]
fn a_tombstone_removes_the_message_from_the_candidates() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[
			Entry::Indexed {
				id: id(1),
				text: "invoice total",
			},
			Entry::Indexed {
				id: id(2),
				text: "invoice reminder",
			},
			Entry::Tombstone { id: id(1) },
		],
	);
	assert_eq!(
		search(dir.path(), &crypto, BINDING, "invoice"),
		Some(vec![id(2)])
	);
}

#[test]
fn a_message_of_one_mib_plus_one_byte_is_always_a_candidate() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	let big = "a".repeat(MAX_INDEXED_BYTES + 1);
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(2),
			text: &big,
		}],
	);
	let hits = search(dir.path(), &crypto, BINDING, "zebra").expect("indexed");
	assert!(hits.contains(&id(2)));
}

#[test]
fn a_cut_record_at_the_end_marks_a_rebuild() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "truncate me please",
		}],
	);
	let path = segment_file(dir.path());
	let bytes = std::fs::read(&path).expect("read");
	std::fs::write(&path, &bytes[..bytes.len() - 5]).expect("truncate");
	assert!(open(dir.path(), &crypto, BINDING).is_none());
	assert!(needs_rebuild(dir.path()));
}

#[test]
fn a_zero_filled_record_in_a_plain_segment_is_damage_so_the_search_scans() {
	let dir = tempfile::tempdir().expect("tempdir");
	let off = MessageCrypto::disabled();
	ready(dir.path());
	put(
		dir.path(),
		&off,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "zero filled",
		}],
	);
	let path = segment_file(dir.path());
	let bytes = std::fs::read(&path).expect("read");
	let mut zeroed = bytes[..frame::HEADER_LEN].to_vec();
	// As long as what was published, so that it is the records that are
	// checked and not the length.
	let mut number = 0;
	while zeroed.len() < bytes.len() {
		zeroed.extend(frame::frame(number, &[0u8; 21]));
		number += 1;
	}
	std::fs::write(&path, &zeroed).expect("write");
	let result = open(dir.path(), &off, BINDING)
		.expect("index present")
		.candidates(&fold("zero"), far(), 100);
	assert!(matches!(result, Err(SearchError::Damaged)));
}

#[test]
fn a_file_copied_from_account_a_is_damaged_for_account_b() {
	let crypto = crypto();
	let dir_a = tempfile::tempdir().expect("tempdir");
	let dir_b = tempfile::tempdir().expect("tempdir");
	ready(dir_a.path());
	put(
		dir_a.path(),
		&crypto,
		"aaaa-a",
		&[Entry::Indexed {
			id: id(1),
			text: "belongs to a",
		}],
	);
	std::fs::create_dir_all(dir_b.path().join(segments::DIR_NAME)).expect("dir");
	std::fs::copy(segment_file(dir_a.path()), segment_file(dir_b.path())).expect("copy");
	// The list of segments too, so that it is the binding that refuses them.
	let manifest = |root: &std::path::Path| root.join(segments::DIR_NAME).join("manifest");
	std::fs::copy(manifest(dir_a.path()), manifest(dir_b.path())).expect("copy");
	ready(dir_b.path());
	let opened = open(dir_b.path(), &crypto, "bbbb-b").expect("header is valid");
	let result = opened.candidates("belongs", far(), 100);
	assert!(matches!(result, Err(SearchError::Damaged)));
}

#[test]
fn a_renamed_account_keeps_its_index_because_the_binding_is_its_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "kept over a rename",
		}],
	);
	let renamed = Keying::for_binding(&crypto, "bob", BINDING).expect("keying");
	let opened = open_at(dir.path(), renamed, crypto.clone())
		.expect("open")
		.expect("index present");
	let hits = opened.candidates("rename", far(), 100).expect("candidates");
	assert_eq!(hits, Some(vec![id(1)]));
}

#[test]
fn a_file_with_a_wrong_header_version_is_discarded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "version drift",
		}],
	);
	let path = segment_file(dir.path());
	let mut bytes = std::fs::read(&path).expect("read");
	bytes[8] = 9;
	std::fs::write(&path, &bytes).expect("write");
	assert!(open(dir.path(), &crypto, BINDING).is_none());
	assert!(!path.exists());
	assert!(needs_rebuild(dir.path()));
}

#[test]
fn a_plain_index_found_with_encryption_on_is_discarded_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	ready(dir.path());
	put(
		dir.path(),
		&MessageCrypto::disabled(),
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "plain mode",
		}],
	);
	assert!(open(dir.path(), &crypto(), BINDING).is_none());
	assert!(!segment_file(dir.path()).exists());
}

#[test]
fn a_plain_index_is_used_when_encryption_is_off() {
	let dir = tempfile::tempdir().expect("tempdir");
	let off = MessageCrypto::disabled();
	ready(dir.path());
	put(
		dir.path(),
		&off,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "plain mode",
		}],
	);
	let hits = search(dir.path(), &off, BINDING, "plain").expect("indexed");
	assert!(hits.contains(&id(1)));
}

#[test]
fn the_sealed_file_holds_no_long_word_of_the_text() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	let word = "vertragsverhandlung";
	let text = format!("Der Straßenbau in München, {word}");
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: &text,
		}],
	);
	let bytes = std::fs::read(segment_file(dir.path())).expect("read");
	assert!(
		!bytes
			.windows(word.len())
			.any(|window| window == word.as_bytes()),
		"the word appears in the file as plain text"
	);
}

/// A small deterministic generator, so the random cases are repeatable.
fn next(state: &mut u64) -> u64 {
	*state ^= *state << 13;
	*state ^= *state >> 7;
	*state ^= *state << 17;
	*state
}

/// The messages of a random mailbox: each text is a few words, some with
/// accents, some CJK, and one partial message.
fn random_mailbox(state: &mut u64, size: usize) -> Vec<(MessageKey, String)> {
	let words = [
		"Résumé",
		"München",
		"invoice",
		"Straßenbau",
		"東京都",
		"天気",
		"meeting",
		"budget",
		"ünïcödé",
		"zebra",
		"a",
		"tö",
		"2026",
		"report",
	];
	(0..size)
		.map(|n| {
			let count = 1 + (next(state) % 12) as usize;
			let text: Vec<&str> = (0..count)
				.map(|_| words[(next(state) % words.len() as u64) as usize])
				.collect();
			(id(n as u128 + 1), text.join(" "))
		})
		.collect()
}

#[test]
fn the_index_answers_what_the_scan_answers_over_random_mailboxes() {
	let crypto = crypto();
	let mut state = 0x2443_0001_u64;
	for round in 0..6 {
		let dir = tempfile::tempdir().expect("tempdir");
		ready(dir.path());
		let mut mailbox = random_mailbox(&mut state, 80);
		if round == 0 {
			mailbox.push((id(10_000), "x".repeat(MAX_INDEXED_BYTES + 1)));
		}
		let entries: Vec<Entry<'_>> = mailbox
			.iter()
			.map(|(message, text)| Entry::Indexed { id: *message, text })
			.collect();
		put(dir.path(), &crypto, BINDING, &entries);
		let index = open(dir.path(), &crypto, BINDING).expect("index present");
		for _ in 0..60 {
			let words = [
				"ü", "resume", "münchen", "東京", "tö", "a", "zebra", "budget",
			];
			let needle = words[(next(&mut state) % words.len() as u64) as usize];
			let folded = fold(needle);
			let scanned: HashSet<MessageKey> = mailbox
				.iter()
				.filter(|(_, text)| fold(text).contains(&folded))
				.map(|(message, _)| *message)
				.collect();
			let via_index: HashSet<MessageKey> = match index.candidates(&folded, far(), 100_000) {
				Ok(Some(candidates)) => candidates
					.into_iter()
					.filter(|message| {
						mailbox
							.iter()
							.find(|(known, _)| known == message)
							.is_some_and(|(_, text)| fold(text).contains(&folded))
					})
					.collect(),
				_ => scanned.clone(),
			};
			assert_eq!(via_index, scanned, "needle {needle:?} in round {round}");
		}
	}
}

#[test]
fn an_index_that_is_not_built_answers_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	set_enabled(true);
	put(
		dir.path(),
		&crypto,
		BINDING,
		&[Entry::Indexed {
			id: id(1),
			text: "not built yet",
		}],
	);
	assert!(open(dir.path(), &crypto, BINDING).is_none());
}

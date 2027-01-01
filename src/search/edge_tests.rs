//! Edges of the index: the exact filter and queue limits, the read bound of a
//! stored message, the account listing, the rebuild position and the tail of
//! a segment. The mailbox and search helpers come from `pass_tests`.

use super::*;

use std::cell::Cell;
use std::fs;
use std::time::{Duration, Instant};

use ring::hmac;
use uuid::Uuid;

use super::indexer::{Read, list_accounts, read_text};
use super::pass_tests::{ACCOUNT, WORD, account_root, append, crypto, data_dir};
use crate::imap::mailbox;
use crate::util::path_component::AccountRoot;

/// A trigram that is distinct for every `n` below 2^24.
fn trigram(n: u32) -> Trigram {
	let ch = |x: u32| char::from_u32(0x100 + x).expect("char");
	[ch(n % 256), ch((n / 256) % 256), ch(n / 65_536)]
}

fn far() -> Instant {
	Instant::now() + Duration::from_secs(60)
}

/// Turn the index on and mark the directory as built, as a finished rebuild does.
fn ready_index(root: &AccountRoot) {
	set_enabled(true);
	segments::set_marker(root.as_path(), segments::INITIALISED).expect("built marker");
}

/// An account with three messages queued and a rebuild that has done one of
/// them: the position is 1 and two messages are not covered yet.
fn one_pass_of_three() -> (tempfile::TempDir, std::path::PathBuf, AccountRoot) {
	let (dir, data) = data_dir();
	let root = account_root(&data);
	set_enabled(true);
	for _ in 0..3 {
		append(&data, "INBOX", WORD);
	}
	rebuild::request(root.as_path()).expect("request");
	assert!(!rebuild::run(&data, &root, &crypto(), 1).expect("first pass"));
	(dir, data, root)
}

#[test]
fn a_filter_of_52428_trigrams_is_65535_bytes_and_52429_is_refused() {
	let key = hmac::Key::new(hmac::HMAC_SHA256, &[7u8; 32]);
	let grams: Vec<Trigram> = (0..52_428).map(trigram).collect();
	let filter = filter::build(grams.clone(), &key).expect("a filter");
	assert_eq!(filter.len(), 65_535);
	let mut more = grams;
	more.push(trigram(52_428));
	assert!(filter::build(more, &key).is_none());
}

#[test]
fn the_same_trigram_under_two_keys_gives_two_probes() {
	let first = hmac::Key::new(hmac::HMAC_SHA256, &[1u8; 32]);
	let second = hmac::Key::new(hmac::HMAC_SHA256, &[2u8; 32]);
	let gram = trigram(9);
	assert_ne!(filter::probe(&gram, &first), filter::probe(&gram, &second));
	assert_ne!(
		filter::build(vec![gram], &first),
		filter::build(vec![gram], &second)
	);
}

#[test]
fn a_stored_file_of_one_mib_plus_64_bytes_is_read_and_one_more_is_not() {
	let (_dir, data) = data_dir();
	let crypto = crypto();
	let id = append(&data, "INBOX", WORD);
	let dir = mailbox::mailbox_dir(&data, ACCOUNT, "INBOX").expect("mailbox dir");
	let path = dir.join(format!("{id}.eml"));
	let queued = queue::Queued {
		id,
		mailbox: "INBOX".to_string(),
	};
	let overhead = crypto.encode(b"").expect("encode").len();
	let stored = |len: usize| crypto.encode(&vec![b'x'; len - overhead]).expect("encode");
	let most = MAX_INDEXED_BYTES + 64;
	fs::write(&path, stored(most)).expect("write");
	assert!(matches!(
		read_text(&data, ACCOUNT, &crypto, &queued),
		Read::Text(_)
	));
	fs::write(&path, stored(most + 1)).expect("write");
	assert!(matches!(
		read_text(&data, ACCOUNT, &crypto, &queued),
		Read::Unread
	));
}

#[test]
fn list_accounts_keeps_only_alice() {
	let (_dir, data) = data_dir();
	let accounts = data.join("accounts");
	fs::create_dir_all(accounts.join("by-id")).expect("by-id");
	// A tab is a control character, which `AccountName` refuses.
	fs::create_dir_all(accounts.join("bad\tname")).expect("invalid");
	assert_eq!(list_accounts(&data), vec![ACCOUNT.to_string()]);
}

#[test]
fn an_account_without_identifier_gives_no_identifier_and_writes_no_segment() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	mailbox::ensure_defaults(&data, ACCOUNT).expect("defaults");
	let root = account_root(&data);
	set_enabled(true);
	let entry = Entry::Indexed {
		id: Uuid::from_u128(1),
		text: "hello",
	};
	assert!(matches!(
		write(&root, &crypto(), &[entry]),
		Err(SearchError::NoIdentifier)
	));
	let written = segments::list(root.as_path()).unwrap_or_default();
	assert!(written.is_empty(), "no segment is written");
}

#[test]
fn a_queue_line_that_is_not_a_uuid_is_skipped_and_the_valid_one_kept() {
	let valid = Uuid::from_u128(5);
	let bytes = format!("not-a-uuid INBOX\n{valid} INBOX\n");
	let parsed = queue::parse(bytes.as_bytes());
	let ids: Vec<Uuid> = parsed.iter().map(|queued| queued.id).collect();
	assert_eq!(ids, vec![valid]);
	assert_eq!(parsed[0].mailbox, "INBOX");
}

#[test]
fn a_queue_line_fills_max_bytes_exactly_and_one_more_is_refused() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	set_enabled(true);
	let dir = root.as_path().join(segments::DIR_NAME);
	fs::create_dir_all(&dir).expect("dir");
	let queue_file = dir.join("queue");
	let max = queue::MAX_LINES as usize * 37;
	// Newlines only, so the file ends in a newline and no cut line is added.
	fs::write(&queue_file, "\n".repeat(max - 43)).expect("fill");
	queue::push(
		root.as_path(),
		ACCOUNT,
		queue::Lane::Pending,
		Uuid::from_u128(6),
		"INBOX",
	)
	.expect("the 43-byte line that ends at MAX_BYTES");
	assert_eq!(fs::metadata(&queue_file).expect("meta").len(), max as u64);
	queue::push(
		root.as_path(),
		ACCOUNT,
		queue::Lane::Pending,
		Uuid::from_u128(7),
		"INBOX",
	)
	.expect("push past the bound");
	assert_eq!(fs::metadata(&queue_file).expect("meta").len(), max as u64);
	assert!(segments::marker_exists(
		root.as_path(),
		segments::REBUILD_MARK
	));
}

#[test]
fn three_matches_at_cap_three_are_found_and_at_cap_two_are_not() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	ready_index(&root);
	let crypto = crypto();
	let ids: Vec<Uuid> = (1..=3).map(Uuid::from_u128).collect();
	let entries: Vec<Entry> = ids
		.iter()
		.map(|id| Entry::Indexed {
			id: *id,
			text: WORD,
		})
		.collect();
	write(&root, &crypto, &entries).expect("write");
	let index = Index::open(&root, &crypto).expect("open").expect("index");
	let mut found = index
		.candidates(WORD, far(), 3)
		.expect("candidates")
		.expect("the index answers");
	found.sort();
	let mut expected = ids;
	expected.sort();
	assert_eq!(found, expected);
	assert!(
		index
			.candidates(WORD, far(), 2)
			.expect("candidates")
			.is_none()
	);
}

#[test]
fn a_rebuild_of_three_with_budget_one_stops_with_two_uncovered_then_goes_on() {
	let (_dir, data, root) = one_pass_of_three();
	let state =
		fs::read_to_string(segments::dir(root.as_path()).join("rebuild.state")).expect("state");
	assert_eq!(state.trim(), "1");
	let uncovered = rebuild::uncovered(root.as_path()).expect("uncovered");
	assert_eq!(uncovered.len(), 2);
	assert!(rebuild::run(&data, &root, &crypto(), 10).expect("next pass"));
	assert!(
		rebuild::uncovered(root.as_path())
			.expect("uncovered")
			.is_empty()
	);
}

#[test]
fn a_rebuild_state_of_abc_covers_all_three() {
	let (_dir, _data, root) = one_pass_of_three();
	fs::write(segments::dir(root.as_path()).join("rebuild.state"), "abc").expect("state");
	let uncovered = rebuild::uncovered(root.as_path()).expect("uncovered");
	assert_eq!(uncovered.len(), 3);
}

#[test]
fn a_rebuild_state_equal_to_the_list_covers_all() {
	let (_dir, _data, root) = one_pass_of_three();
	fs::write(segments::dir(root.as_path()).join("rebuild.state"), "3").expect("state");
	let uncovered = rebuild::uncovered(root.as_path()).expect("uncovered");
	assert!(uncovered.is_empty());
}

#[test]
fn a_rebuild_state_past_the_list_starts_over() {
	for state in ["4", "99"] {
		let (_dir, data, root) = one_pass_of_three();
		fs::write(segments::dir(root.as_path()).join("rebuild.state"), state).expect("state");
		let uncovered = rebuild::uncovered(root.as_path()).expect("uncovered");
		assert_eq!(uncovered.len(), 3, "state {state}");
		assert!(
			rebuild::run(&data, &root, &crypto(), 10).expect("pass"),
			"state {state}"
		);
		assert!(
			rebuild::uncovered(root.as_path())
				.expect("uncovered")
				.is_empty(),
			"state {state}"
		);
	}
}

#[test]
fn a_segment_without_the_built_mark_reads_as_partial() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	set_enabled(true);
	let entry = Entry::Indexed {
		id: Uuid::from_u128(1),
		text: WORD,
	};
	write(&root, &crypto(), &[entry]).expect("write");
	let inspection = rebuild::inspect(&root, &crypto()).expect("inspect");
	assert!(inspection.partial);
}

#[test]
fn a_message_both_removed_and_pending_stays_a_candidate() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	ready_index(&root);
	let id = append(&data, "INBOX", WORD);
	queue::push(root.as_path(), ACCOUNT, queue::Lane::Removed, id, "").expect("removed");
	let pending = queue::pending_ids(root.as_path()).expect("pending");
	assert!(pending.contains(&id));
	let hits = query::text_candidates(&root, &crypto(), &[WORD]);
	let hits = hits.expect("a built index answers");
	assert!(hits.contains(&id), "{hits:?}");
}

#[test]
fn a_rebuild_with_no_budget_owes_the_job_and_a_later_pass_finishes_it() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	set_enabled(true);
	for _ in 0..3 {
		append(&data, "INBOX", WORD);
	}
	rebuild::request(root.as_path()).expect("request");
	assert!(!rebuild::run(&data, &root, &crypto(), 0).expect("empty pass"));
	assert_eq!(
		rebuild::uncovered(root.as_path()).expect("uncovered").len(),
		3
	);
	assert!(rebuild::pending(root.as_path()), "the job is still owed");
	assert!(rebuild::run(&data, &root, &crypto(), 10).expect("next pass"));
	assert!(
		rebuild::uncovered(root.as_path())
			.expect("uncovered")
			.is_empty()
	);
}

#[test]
fn a_compaction_stopped_after_its_first_segment_keeps_the_marker_and_the_hits() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	ready_index(&root);
	let id = |n: u128| Uuid::from_u128(n);
	// Three segments of 1000 records each: the first two each hold a record
	// of id 1 and of id 1001 that a newer record supersedes.
	let mut first = vec![Entry::Indexed {
		id: id(1),
		text: "zanzibar",
	}];
	first.extend((2..=1000).map(|n| Entry::Indexed {
		id: id(n),
		text: "filler",
	}));
	let mut second = vec![
		Entry::Indexed {
			id: id(1),
			text: "zanzibar",
		},
		Entry::Indexed {
			id: id(1001),
			text: "zanzibar",
		},
	];
	second.extend((1002..2000).map(|n| Entry::Indexed {
		id: id(n),
		text: "filler",
	}));
	let third = [Entry::Indexed {
		id: id(1001),
		text: "zanzibar",
	}];
	for batch in [&first[..], &second[..], &third[..]] {
		write(&root, &crypto(), batch).expect("write");
	}
	segments::put_marker(root.as_path(), segments::COMPACT_DUE).expect("due");
	let before = query::text_candidates(&root, &crypto(), &["zanzibar"]).expect("hits");
	assert!(before.contains(&id(1)) && before.contains(&id(1001)));

	// The stop closure is asked before each of the three segments in the
	// first pass (calls 1 to 3) and before each segment of the second pass
	// (calls 4 and 5): the fifth ask answers yes, after one segment is rewritten.
	let asked = Cell::new(0usize);
	let stop = || {
		asked.set(asked.get() + 1);
		asked.get() >= 5
	};
	let keying = Keying::for_account(&root, &crypto()).expect("keying");
	let rewritten = segments::compact(root.as_path(), &keying, &crypto(), &stop).expect("compact");
	assert_eq!(rewritten, 1);
	assert!(segments::marker_exists(
		root.as_path(),
		segments::COMPACT_DUE
	));
	let after = query::text_candidates(&root, &crypto(), &["zanzibar"]).expect("hits");
	assert_eq!(after, before);
}

#[test]
fn a_torn_last_segment_then_a_write_needs_a_rebuild_before_candidates_answer() {
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	set_enabled(true);
	let ids = [append(&data, "INBOX", WORD), append(&data, "INBOX", WORD)];
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("index");
	let segment = segments::dir(root.as_path()).join("segment-00000000.seg");
	let bytes = fs::read(&segment).expect("segment");
	fs::write(&segment, &bytes[..bytes.len() - 5]).expect("tear");
	// segments.rs open_last marks a torn last segment for a rebuild and the
	// write starts a new segment, so the write itself is Ok.
	write(
		&root,
		&crypto(),
		&[Entry::Indexed {
			id: ids[1],
			text: WORD,
		}],
	)
	.expect("the write starts a new segment after the torn one");
	assert!(needs_rebuild(root.as_path()));
	assert!(query::text_candidates(&root, &crypto(), &[WORD]).is_none());
	rebuild::request(root.as_path()).expect("request");
	assert!(rebuild::run(&data, &root, &crypto(), usize::MAX).expect("rebuild"));
	let hits = query::text_candidates(&root, &crypto(), &[WORD]).expect("hits");
	assert!(hits.contains(&ids[0]) && hits.contains(&ids[1]));
}

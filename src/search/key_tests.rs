//! The index against the scans: every IMAP and JMAP key over rich messages, the
//! discard that a key change makes, tombstones, and an index sealed under a key
//! that is gone.

use super::*;

use std::time::{Duration, Instant};

use uuid::Uuid;

use super::readings::indexed_text;
use crate::imap::session::search_content::searchable;
use crate::imap::session::{search_fields, search_header};

fn crypto() -> MessageCrypto {
	MessageCrypto::for_test(&crate::test_support::fixtures::bytes::<32>())
}

fn id(n: u128) -> MessageKey {
	Uuid::from_u128(n)
}

fn far() -> Instant {
	Instant::now() + Duration::from_secs(60)
}

const BINDING: &str = "00000000-0000-7000-8000-000000000002";

fn ready(root: &Path) {
	set_enabled(true);
	segments::set_marker(root, segments::INITIALISED).expect("built marker");
}

fn put(root: &Path, crypto: &MessageCrypto, entries: &[Entry<'_>]) {
	let keying = Keying::for_binding(crypto, "alice", BINDING).expect("keying");
	write_at(root, &keying, crypto, entries).expect("write");
}

fn open(root: &Path, crypto: &MessageCrypto) -> Option<Index> {
	let keying = Keying::for_binding(crypto, "alice", BINDING).expect("keying");
	open_at(root, keying, crypto.clone()).expect("open")
}

/// A small deterministic generator, so the random cases are repeatable.
fn next(state: &mut u64) -> u64 {
	*state ^= *state << 13;
	*state ^= *state >> 7;
	*state ^= *state << 17;
	*state
}

const FROMS: [&str; 5] = [
	"Jöhn Doe <john@x.test>",
	"mary@y.test",
	"\"Doe, Ann\" <ann@z.test>",
	"=?UTF-8?Q?J=C3=B6rg?= <joerg@x.test>",
	"Zoë <zoe@y.test>",
];

const TOS: [&str; 3] = ["bob@x.test", "Zoë <zoe@y.test>, carl@w.test", "dana@x.test"];

const SUBJECTS: [&str; 5] = [
	"=?UTF-8?Q?r=C3=A9sum=C3=A9?=",
	"café menu",
	"A & B",
	"Straßenbau",
	"budget review",
];

const HTML: [&str; 4] = [
	"<p>caf&eacute; &amp; cr&egrave;me</p>",
	"<p>hel<b>lo</b> wor<i>ld</i></p>",
	"<div>budget&nbsp;report <a href=\"x\">link</a></div>",
	"<p>Résumé enclosed: résumé.pdf</p>",
];

const PLAIN: [&str; 3] = ["hello world", "invoice attached", "zebra crème"];

/// A message in one of three shapes: a single HTML part, a plain part with an
/// attachment named with accents, or a single plain part. Each has an encoded
/// or plain subject, and one or two sender addresses.
fn message(state: &mut u64, n: usize) -> (MessageKey, Vec<u8>) {
	let pick = |state: &mut u64, pool: &[&'static str]| -> String {
		pool[(next(state) % pool.len() as u64) as usize].to_string()
	};
	let mut from = pick(state, &FROMS);
	if next(state).is_multiple_of(3) {
		from = format!("{from}, {}", pick(state, &FROMS));
	}
	let to = pick(state, &TOS);
	let subject = pick(state, &SUBJECTS);
	let html = format!("{} {}", pick(state, &HTML), pick(state, &HTML));
	let plain = pick(state, &PLAIN);
	let head = format!(
		"From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\n"
	);
	let raw = match n % 3 {
		0 => format!("{head}Content-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n"),
		1 => format!(
			"{head}Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
			 --b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n\
			 --b1\r\nContent-Type: application/pdf\r\n\
			 Content-Disposition: attachment; filename=\"résumé.pdf\"\r\n\r\nPDFDATA\r\n\
			 --b1--\r\n"
		),
		_ => format!("{head}Content-Type: text/plain; charset=utf-8\r\n\r\n{plain}\r\n"),
	};
	(id(n as u128 + 1), raw.into_bytes())
}

/// Every key, and whether its scan finds `needle` in `raw`. The scans are the
/// functions `imap::session` runs.
fn scan_hits(needle: &str, raw: &[u8]) -> Vec<(&'static str, bool)> {
	let lower = needle.to_lowercase();
	let text = searchable(raw);
	vec![
		("TEXT", text.contains(&lower)),
		("BODY", search_fields::body_matches(&lower, &text)),
		(
			"SUBJECT",
			search_header::header_matches("subject", &lower, raw),
		),
		("FROM", search_header::header_matches("from", &lower, raw)),
		("TO", search_header::header_matches("to", &lower, raw)),
		("CC", search_header::header_matches("cc", &lower, raw)),
		("BCC", search_header::header_matches("bcc", &lower, raw)),
		(
			"HEADER x-note",
			search_header::header_matches("x-note", &lower, raw),
		),
	]
}

#[test]
fn the_index_answers_what_every_scan_answers_over_rich_messages() {
	let crypto = crypto();
	let mut state = 0x2443_0004_u64;
	let dir = tempfile::tempdir().expect("tempdir");
	ready(dir.path());
	let mailbox: Vec<(MessageKey, Vec<u8>)> = (0..150).map(|n| message(&mut state, n)).collect();
	let texts: Vec<(MessageKey, String)> = mailbox
		.iter()
		.map(|(message, raw)| (*message, indexed_text(raw)))
		.collect();
	let entries: Vec<Entry<'_>> = texts
		.iter()
		.map(|(message, text)| Entry::Indexed { id: *message, text })
		.collect();
	put(dir.path(), &crypto, &entries);
	let index = open(dir.path(), &crypto).expect("index present");
	let needles = [
		"café",
		"cafe",
		"a & b",
		"hello",
		"hello world",
		"lo wor",
		"world",
		"résumé",
		"resume",
		"crème",
		"creme",
		"john",
		"joerg",
		"doe, ann",
		"ann@z.test",
		"zoë",
		"zoe@y.test",
		"carl@w.test",
		"straßenbau",
		"budget report",
		"résumé.pdf",
		"&amp;",
		"menu café",
	];
	assert_proposes(&index, &mailbox, &needles);
}

/// Assert that the index proposes every message a scan finds, for each needle.
/// Proposed messages are scanned afterwards, so this makes both answers equal.
fn assert_proposes(index: &Index, mailbox: &[(MessageKey, Vec<u8>)], needles: &[&str]) {
	let everyone: HashSet<MessageKey> = mailbox.iter().map(|(message, _)| *message).collect();
	for needle in needles {
		let proposed: HashSet<MessageKey> = match index
			.candidates(&fold(needle), far(), 100_000)
			.expect("candidates")
		{
			Some(ids) => ids.into_iter().collect(),
			None => everyone.clone(),
		};
		for (message, raw) in mailbox {
			for (label, hit) in scan_hits(needle, raw) {
				assert!(
					!hit || proposed.contains(message),
					"{label} for {needle:?} finds message {message}, which the index does not propose"
				);
			}
		}
	}
}

#[test]
fn chinese_folding_and_soft_line_breaks_are_proposed_as_the_scan_finds_them() {
	let crypto = crypto();
	let dir = tempfile::tempdir().expect("tempdir");
	ready(dir.path());
	let head = "From: a@x.test\r\nTo: b@x.test\r\n";
	let quoted =
		"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable";
	let raws = [
		format!(
			"{head}Subject: minutes\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\u{4f1a}\u{8bae}\u{7eaa}\u{8981}\u{5728}\u{9644}\u{4ef6}\u{4e2d}\r\n"
		),
		format!("{head}Subject: ZEBRA CROSSING\r\n\r\nTHE LOUD NOTICE\r\n"),
		format!("{head}Subject: annual budget\r\n forecast review\r\n\r\nshort\r\n"),
		format!("{head}Subject: soft\r\n{quoted}\r\n\r\nthe quar=\r\nterly caf=C3=A9 figures\r\n"),
		format!(
			"{head}Subject: page\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>green <b>lan</b>tern</p>\r\n"
		),
	];
	let mailbox: Vec<(MessageKey, Vec<u8>)> = raws
		.into_iter()
		.enumerate()
		.map(|(n, raw)| (id(n as u128 + 1), raw.into_bytes()))
		.collect();
	let texts: Vec<(MessageKey, String)> = mailbox
		.iter()
		.map(|(message, raw)| (*message, indexed_text(raw)))
		.collect();
	let entries: Vec<Entry<'_>> = texts
		.iter()
		.map(|(message, text)| Entry::Indexed { id: *message, text })
		.collect();
	put(dir.path(), &crypto, &entries);
	let index = open(dir.path(), &crypto).expect("index present");
	let needles = [
		"\u{7eaa}\u{8981}\u{5728}",
		"\u{4f1a}\u{8bae}",
		"zebra crossing",
		"loud notice",
		"budget forecast",
		"quarterly",
		"caf\u{e9} figures",
		"green",
		"<b>lan</b>",
	];
	for needle in needles {
		assert!(
			mailbox
				.iter()
				.any(|(_, raw)| scan_hits(needle, raw).iter().any(|(_, hit)| *hit)),
			"no scan finds {needle:?}, so the case proves nothing"
		);
	}
	assert_proposes(&index, &mailbox, &needles);
}

#[test]
fn discard_marks_the_account_for_a_rebuild_and_removes_its_segments() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		&[Entry::Indexed {
			id: id(1),
			text: "invoice of march",
		}],
	);
	assert!(open(dir.path(), &crypto).is_some());
	discard(dir.path()).expect("discard");
	assert!(needs_rebuild(dir.path()));
	assert!(segments::list(dir.path()).expect("list").is_empty());
	assert!(open(dir.path(), &crypto).is_none());
}

#[test]
fn a_tombstone_takes_a_message_out_for_an_expunge_a_move_and_a_destroy_alike() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		&[
			Entry::Indexed {
				id: id(1),
				text: "invoice of march",
			},
			Entry::Indexed {
				id: id(2),
				text: "invoice of april",
			},
		],
	);
	put(dir.path(), &crypto, &[Entry::Tombstone { id: id(1) }]);
	let index = open(dir.path(), &crypto).expect("index present");
	let found = index
		.candidates(&fold("invoice"), far(), 100_000)
		.expect("candidates")
		.expect("a plan");
	assert_eq!(found, vec![id(2)]);
}

#[test]
fn an_index_sealed_under_a_key_that_is_gone_is_discarded_and_marked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = crypto();
	ready(dir.path());
	put(
		dir.path(),
		&crypto,
		&[Entry::Indexed {
			id: id(1),
			text: "invoice of march",
		}],
	);
	let gone = MessageCrypto::for_test(&[7u8; 32]);
	assert!(open(dir.path(), &gone).is_none());
	assert!(segments::list(dir.path()).expect("list").is_empty());
	assert!(needs_rebuild(dir.path()));
}

#[test]
fn discard_of_an_account_without_an_index_creates_no_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	discard(dir.path()).expect("discard");
	assert!(!index_dir(dir.path()).exists());
	assert!(!needs_rebuild(dir.path()));
}

/// Build 100,000 synthetic messages and time the index against the scan.
/// Run by hand: `turno cargo test --release -- --ignored --nocapture
/// the_index_of_a_hundred_thousand_messages_by_hand`.
#[test]
#[ignore = "by hand: builds 100,000 messages and times the index against the scan"]
fn the_index_of_a_hundred_thousand_messages_by_hand() {
	const COUNT: usize = 100_000;
	let crypto = crypto();
	let dir = tempfile::tempdir().expect("tempdir");
	ready(dir.path());
	let mut state = 0x2443_0003_u64;
	let texts: Vec<(MessageKey, String)> = (0..COUNT)
		.map(|n| {
			let (message, raw) = message(&mut state, n);
			(message, searchable(&raw))
		})
		.collect();
	let started = Instant::now();
	for chunk in texts.chunks(500) {
		let entries: Vec<Entry<'_>> = chunk
			.iter()
			.map(|(message, text)| Entry::Indexed { id: *message, text })
			.collect();
		put(dir.path(), &crypto, &entries);
	}
	let built = started.elapsed();
	let bytes: u64 = std::fs::read_dir(segments::dir(dir.path()))
		.expect("index folder")
		.flatten()
		.filter_map(|entry| entry.metadata().ok())
		.map(|metadata| metadata.len())
		.sum();
	let index = open(dir.path(), &crypto).expect("index present");
	let folded = fold("invoice");
	let started = Instant::now();
	let found = index
		.candidates(&folded, far(), COUNT)
		.expect("candidates")
		.map_or(0, |ids| ids.len());
	let with_index = started.elapsed();
	let started = Instant::now();
	let scanned = texts
		.iter()
		.filter(|(_, text)| fold(text).contains(&folded))
		.count();
	let with_scan = started.elapsed();
	eprintln!(
		"messages {COUNT}, bytes per message {:.1}, build {built:?}, \
		 search with index {with_index:?} ({found} candidates), \
		 search with scan {with_scan:?} ({scanned} matches)",
		bytes as f64 / COUNT as f64
	);
	assert!(scanned <= found, "the index must propose every match");
}

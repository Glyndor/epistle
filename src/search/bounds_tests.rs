//! The bounds of a search and of an index, told by what is read, never by time.

use std::time::{Duration, Instant};

use super::pass_tests::{ACCOUNT, WORD, account_root, append, crypto, data_dir};
use super::*;

use crate::imap::command::SearchKey;
use crate::search::indexer::drain_account;

fn segment_count(root: &std::path::Path) -> usize {
	segments::list(root).expect("list").len()
}

#[test]
fn many_terms_share_one_deadline_and_a_passed_one_gives_the_scan() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	let ids: Vec<_> = (0..3).map(|_| append(&data, "INBOX", WORD)).collect();
	drain_account(&data, ACCOUNT, &crypto(), false).expect("drain");
	let root = account_root(&data);
	let terms: Vec<SearchKey> = (0..20).map(|_| SearchKey::Text(WORD.to_string())).collect();
	let search = |deadline| {
		SEGMENT_SCANS.set(0);
		let found = query::index_imap_candidates(&root, &crypto(), &terms, &ids, deadline);
		(found, SEGMENT_SCANS.get())
	};
	let (found, scanned) = search(Instant::now() + Duration::from_secs(600));
	let found = found.expect("candidates");
	assert!(ids.iter().all(|id| found.contains(id)));
	assert_eq!(scanned, terms.len());
	// `None` is the scan of every message, with the limits the scan has.
	assert_eq!(search(Instant::now()), (None, 0));
}

#[test]
fn the_segments_stop_at_the_cap_and_the_account_ends_too_large() {
	set_enabled(true);
	const CAP: usize = 3;
	SEGMENT_CAP.set(CAP);
	let (_dir, data) = data_dir();
	drain_account(&data, ACCOUNT, &crypto(), false).expect("first drain");
	let root = account_root(&data);
	let path = root.as_path();
	let fill: Vec<Entry<'_>> = (1..=(CAP * RECORDS_PER_SEGMENT) as u128)
		.map(|number| Entry::Tombstone {
			id: uuid::Uuid::from_u128(number),
		})
		.collect();
	write(&root, &crypto(), &fill).expect("up to the cap");
	assert_eq!(segment_count(path), CAP);
	for _ in 0..3 {
		let one = [Entry::Tombstone {
			id: uuid::Uuid::from_u128(u128::MAX),
		}];
		assert!(matches!(
			write(&root, &crypto(), &one),
			Err(SearchError::Full)
		));
		// The cap and the one segment with the overflow marker.
		assert_eq!(segment_count(path), CAP + 1);
	}
	append(&data, "INBOX", WORD);
	let report = drain_account(&data, ACCOUNT, &crypto(), false).expect("gives up");
	assert!(report.too_large);
	for _ in 0..3 {
		append(&data, "INBOX", WORD);
		let report = drain_account(&data, ACCOUNT, &crypto(), false).expect("later pass");
		assert!(!report.too_large, "said once");
		assert_eq!(segment_count(path), 0);
		assert!(!rebuild::pending(path));
		assert!(queue::pending_ids(path).expect("queue").is_empty());
	}
	assert!(
		rebuild::inspect(&root, &crypto())
			.expect("inspect")
			.too_large
	);
	assert_eq!(query::text_candidates(&root, &crypto(), &[WORD]), None);
	rebuild::request(&root).expect("asked again");
	assert!(!rebuild::too_large(path));
}

#[test]
fn a_long_list_left_by_a_rebuild_is_not_read() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	for _ in 0..80 {
		append(&data, "INBOX", WORD);
	}
	let root = account_root(&data);
	let path = root.as_path();
	rebuild::request(path).expect("request");
	assert!(!rebuild::run(&data, &root, &crypto(), 1).expect("one message"));
	rebuild::LIST_READS.set(0);
	assert_eq!(query::text_candidates(&root, &crypto(), &[WORD]), None);
	let terms = [SearchKey::Text(WORD.to_string())];
	assert_eq!(query::imap_candidates(&root, &crypto(), &terms, &[]), None);
	assert_eq!(rebuild::LIST_READS.get(), 0);
}

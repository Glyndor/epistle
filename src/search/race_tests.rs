//! Searches that overlap a write, a compaction or a discard of the index, and
//! the states that send a search to the messages.

use super::*;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::mpsc;
use std::time::Duration;

use uuid::Uuid;

use crate::imap::mailbox;
use crate::util::path_component::AccountName;
use crate::util::path_component::AccountRoot;

const ACCOUNT: &str = "alice";
const BINDING: &str = "00000000-0000-7000-8000-000000000002";

static KEY: LazyLock<[u8; 32]> = LazyLock::new(crate::test_support::fixtures::bytes::<32>);

fn crypto() -> MessageCrypto {
	MessageCrypto::for_test(&*KEY)
}

fn id(n: u128) -> MessageKey {
	Uuid::from_u128(n)
}

fn far() -> Instant {
	Instant::now() + Duration::from_secs(60)
}

fn keying() -> Keying {
	Keying::for_binding(&crypto(), ACCOUNT, BINDING).expect("keying")
}

fn put(root: &Path, entries: &[Entry<'_>]) {
	write_at(root, &keying(), &crypto(), entries).expect("write");
}

/// An index directory marked as built, holding one message.
fn built() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	set_enabled(true);
	segments::set_marker(dir.path(), segments::INITIALISED).expect("built marker");
	put(
		dir.path(),
		&[Entry::Indexed {
			id: id(1),
			text: "zanzibar",
		}],
	);
	dir
}

fn open(root: &Path) -> Option<Index> {
	open_at(root, keying(), crypto()).expect("open")
}

fn candidates(index: &Index) -> Option<Vec<MessageKey>> {
	index
		.candidates(&fold("zanzibar"), far(), 100_000)
		.expect("candidates")
}

fn append(data: &Path, word: &str) -> Uuid {
	let body = format!("Subject: note\r\n\r\n{word} body text\r\n");
	mailbox::append(data, ACCOUNT, "INBOX", &[], body.as_bytes(), &crypto()).expect("append")
}

#[tokio::test]
async fn a_message_indexed_while_a_search_reads_is_not_left_out() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data: PathBuf = dir.path().to_path_buf();
	set_enabled(true);
	mailbox::ensure_defaults(&data, ACCOUNT).expect("defaults");
	let root = AccountName::new(ACCOUNT)
		.expect("account name")
		.root(&data)
		.expect("account root");
	std::fs::write(
		root.as_path().join("account.id"),
		format!("{}\n", crate::directory_store::AccountId::new()),
	)
	.expect("marker");
	append(&data, "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	let waiting = append(&data, "zanzibar");

	let mut hold = crate::pause::hold("search_segment_read", &root.as_path().display().to_string());
	let search = std::thread::spawn({
		let data = data.clone();
		move || {
			let root = AccountName::new(ACCOUNT)
				.expect("account name")
				.root(&data)
				.expect("account root");
			query::text_candidates(&root, &crypto(), &["zanzibar"])
		}
	});
	assert!(hold.reached().await, "the search reads a segment");
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	drop(hold);

	if let Some(found) = search.join().expect("search") {
		assert!(found.contains(&waiting), "left out: {found:?}");
	}
}

/// A data directory with a built index over one message, and its account root.
fn drained() -> (tempfile::TempDir, AccountRoot) {
	let dir = tempfile::tempdir().expect("tempdir");
	set_enabled(true);
	mailbox::ensure_defaults(dir.path(), ACCOUNT).expect("defaults");
	let root = AccountName::new(ACCOUNT)
		.expect("account name")
		.root(dir.path())
		.expect("account root");
	std::fs::write(
		root.as_path().join("account.id"),
		format!("{}\n", crate::directory_store::AccountId::new()),
	)
	.expect("marker");
	append(dir.path(), "seedword");
	indexer::drain_account(dir.path(), ACCOUNT, &crypto(), true).expect("drain");
	(dir, root)
}

#[tokio::test]
async fn a_message_published_between_two_terms_stays_a_candidate() {
	let (dir, root) = drained();
	let path = root.as_path().to_path_buf();
	let waiting = append(dir.path(), "alpha beta");
	// Visible, and not queued yet: the delivery is between its two writes.
	std::fs::remove_file(segments::dir(&path).join("queue")).expect("unqueue");

	let mut hold = crate::pause::hold("search_segment_read", &path.display().to_string());
	let search = std::thread::spawn({
		let root = root.clone();
		move || {
			let terms = [
				crate::imap::command::SearchKey::Text("alpha".to_string()),
				crate::imap::command::SearchKey::Text("beta".to_string()),
			];
			query::index_imap_candidates(&root, &crypto(), &terms, &[waiting], far())
		}
	});
	assert!(hold.reached().await, "the first term reads a segment");
	queue::push(&path, ACCOUNT, queue::Lane::Pending, waiting, "INBOX").expect("push");
	indexer::drain_account(dir.path(), ACCOUNT, &crypto(), true).expect("drain");
	drop(hold);

	let found = search.join().expect("search").expect("a plan");
	assert!(found.contains(&waiting), "left out: {found:?}");
}

#[test]
fn a_stopped_pass_reads_no_further_and_leaves_its_work_queued() {
	use super::payload::counts;
	let (dir, root) = drained();
	let waiting: Vec<Uuid> = (0..5).map(|_| append(dir.path(), "zanzibar")).collect();
	// The stop is asked for once two messages are read.
	counts::MADE.set(0);
	let stop = || counts::MADE.get() >= 2;
	let report = indexer::drain_account_until(
		dir.path(),
		ACCOUNT,
		&crypto(),
		false,
		&mut indexer::Pace::default(),
		&stop,
	)
	.expect("stopped pass");
	assert_eq!((counts::MADE.get(), report.indexed), (2, 0));

	indexer::drain_account(dir.path(), ACCOUNT, &crypto(), false).expect("resumed pass");
	assert_eq!(counts::MADE.get(), 7);
	let found = query::text_candidates(&root, &crypto(), &["zanzibar"]).expect("index");
	assert!(waiting.iter().all(|id| found.contains(id)), "{found:?}");
}

#[test]
fn a_stopped_rebuild_keeps_its_checkpoint_and_finishes_later() {
	use super::payload::counts;
	let (dir, root) = drained();
	append(dir.path(), "zanzibar");
	super::rebuild::request(root.as_path()).expect("request");
	counts::MADE.set(0);
	let done = super::rebuild::run_until(
		dir.path(),
		&root,
		&crypto(),
		usize::MAX,
		&mut indexer::Pace::default(),
		&|| true,
	)
	.expect("stopped");
	assert!(!done);
	assert_eq!(counts::MADE.get(), 0);
	assert!(super::rebuild::run(dir.path(), &root, &crypto(), usize::MAX).expect("finished"));
}

#[tokio::test]
async fn a_compaction_during_a_search_sends_it_to_the_messages() {
	let dir = built();
	let root = dir.path().to_path_buf();
	// Message 1 and enough others to fill the first segment, then one more
	// record so that there is a second one.
	let fillers: Vec<Entry<'_>> = (2..=RECORDS_PER_SEGMENT as u128 + 1)
		.map(|n| Entry::Indexed {
			id: id(n),
			text: "filler",
		})
		.collect();
	put(&root, &fillers);
	let index = open(&root).expect("index present");

	let mut hold = crate::pause::hold("search_segment_read", &root.display().to_string());
	let search = std::thread::spawn(move || candidates(&index));
	assert!(hold.reached().await, "the newest segment was read");
	let mut later = vec![Entry::Indexed {
		id: id(1),
		text: "zanzibar",
	}];
	later.extend((2..700).map(|n| Entry::Tombstone { id: id(n) }));
	put(&root, &later);
	let rewritten = segments::compact(&root, &keying(), &crypto(), &|| false).expect("compact");
	assert!(rewritten > 0, "the first segment is mostly dead");
	drop(hold);

	assert_eq!(search.join().expect("search"), None);
}

#[test]
fn an_index_opened_before_a_discard_gives_no_candidates() {
	let dir = built();
	let index = open(dir.path()).expect("index present");
	discard(dir.path()).expect("discard");
	assert_eq!(candidates(&index), None);
}

#[test]
fn a_record_cut_after_the_index_was_opened_gives_no_candidates() {
	let dir = built();
	let index = open(dir.path()).expect("index present");
	let segment = dir
		.path()
		.join(segments::DIR_NAME)
		.join("segment-00000000.seg");
	std::fs::OpenOptions::new()
		.append(true)
		.open(segment)
		.expect("segment")
		.write_all(&[0, 0, 0])
		.expect("cut record");
	assert_eq!(candidates(&index), None);
}

#[test]
fn a_rebuild_that_has_not_listed_the_messages_gives_no_index() {
	let dir = built();
	rebuild::request(dir.path()).expect("request");
	assert!(open(dir.path()).is_none());
}

#[test]
fn a_busy_segment_turn_is_given_up_after_a_deadline() {
	let dir = built();
	let root = dir.path().to_path_buf();
	let turn = turns::take(&root).expect("turn");
	let (done, result) = mpsc::channel();
	std::thread::spawn(move || {
		let written = write_at(
			&root,
			&keying(),
			&crypto(),
			&[Entry::Tombstone { id: id(1) }],
		);
		done.send(written).expect("send");
	});
	let written = result
		.recv_timeout(Duration::from_secs(30))
		.expect("the write returns while the turn is held");
	assert!(
		matches!(&written, Err(SearchError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut),
		"{written:?}"
	);
	drop(turn);
}

/// Runs a publication prepared at the current generation, calls `between`
/// while it has not published yet, and says whether it published.
async fn publish_around(root: &Path, between: impl FnOnce()) -> bool {
	let at = epoch(root).expect("epoch").expect("open index");
	let mut hold = crate::pause::hold("search_before_publish", &root.display().to_string());
	let target = root.to_path_buf();
	let writer = std::thread::spawn(move || {
		let entries = [Entry::Indexed {
			id: id(2),
			text: "quetzal",
		}];
		write_since(&target, &keying(), &crypto(), &entries, at).expect("write")
	});
	assert!(hold.reached().await, "the writer stopped before publishing");
	between();
	drop(hold);
	writer.join().expect("writer")
}

/// The index files that hold something about mail.
fn holding_mail(root: &Path) -> Vec<String> {
	rebuild::entries(root)
		.expect("entries")
		.into_iter()
		.filter(|name| !name.ends_with(".lock") && name != segments::DISABLED)
		.collect()
}

#[tokio::test]
async fn an_account_turned_off_before_a_batch_publishes_keeps_nothing() {
	let dir = built();
	let root = dir.path().to_path_buf();
	let published = publish_around(&root, || {
		rebuild::set_account(&root, false).expect("off");
	})
	.await;
	assert!(!published);
	assert_eq!(holding_mail(&root), Vec::<String>::new());
}

#[tokio::test]
async fn a_batch_does_not_create_again_the_folder_of_a_removed_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path().join("alice");
	std::fs::create_dir(&root).expect("account folder");
	set_enabled(true);
	put(
		&root,
		&[Entry::Indexed {
			id: id(1),
			text: "zanzibar",
		}],
	);
	let published = publish_around(&root, || {
		let _held = retire(&root);
		std::fs::remove_dir_all(&root).expect("remove the account");
	})
	.await;
	assert!(!published);
	assert!(!root.exists());
}

#[tokio::test]
async fn a_batch_read_before_a_discard_is_not_published_after_it() {
	// The generation is on disk, so this is the discard of another process too.
	let dir = built();
	let root = dir.path().to_path_buf();
	let published = publish_around(&root, || discard(&root).expect("discard")).await;
	assert!(!published);
	assert!(segments::list(&root).expect("list").is_empty());
}

fn three_segments() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	set_enabled(true);
	segments::set_marker(dir.path(), segments::INITIALISED).expect("built marker");
	let entries: Vec<Entry<'_>> = (0..2 * RECORDS_PER_SEGMENT as u128 + 1)
		.map(|n| Entry::Indexed {
			id: id(n + 1),
			text: "zanzibar",
		})
		.collect();
	put(dir.path(), &entries);
	assert_eq!(segments::list(dir.path()).expect("list"), vec![0, 1, 2]);
	dir
}

fn found_in(root: &Path) -> Option<usize> {
	open(root).and_then(|index| candidates(&index).map(|found| found.len()))
}

#[test]
fn a_missing_short_or_foreign_segment_is_answered_by_the_scan() {
	let all = 2 * RECORDS_PER_SEGMENT + 1;
	let dir = three_segments();
	let root = dir.path();
	assert_eq!(found_in(root), Some(all));
	let file = |number: u32| segments::dir(root).join(format!("segment-{number:08}.seg"));
	let whole = [1, 2].map(|number| std::fs::read(file(number)).expect("read"));
	// A gap, then a missing last segment, then one cut short.
	for (number, left) in [(1, None), (2, None), (1, Some(whole[0].len() / 2))] {
		match left {
			Some(length) => {
				std::fs::write(file(number), &whole[number as usize - 1][..length]).expect("cut")
			}
			None => std::fs::remove_file(file(number)).expect("remove"),
		}
		assert_eq!(found_in(root), None, "segment {number}, {left:?}");
		assert!(segments::marker_exists(root, segments::REBUILD_MARK));
		std::fs::write(file(number), &whole[number as usize - 1]).expect("back");
		segments::remove(root, segments::REBUILD_MARK).expect("clear");
		assert_eq!(found_in(root), Some(all));
	}
	let other = three_segments();
	std::fs::copy(
		segments::dir(other.path()).join("segment-00000001.seg"),
		file(1),
	)
	.expect("copy");
	assert_eq!(found_in(root), None, "a segment of another generation");
}

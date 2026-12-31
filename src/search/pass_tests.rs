//! The index pass end to end: a message appended through the mailbox, drained
//! by the background pass and searched through the same entry the IMAP and
//! JMAP text filters use. The sealing key is fixed for the process; the
//! mailbox helpers below are local because `tests.rs` has no mailbox fixtures.

use super::*;

use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use std::sync::LazyLock;

use crate::imap::mailbox;
use crate::util::path_component::AccountName;

pub(super) const ACCOUNT: &str = "alice";
pub(super) const WORD: &str = "zanzibarquokka";

/// One sealing key for the whole test. `tests::crypto` draws a new key on each
/// call, so a segment written by one call would not open under the next.
static KEY: LazyLock<[u8; 32]> = LazyLock::new(crate::test_support::fixtures::bytes::<32>);

pub(super) fn crypto() -> MessageCrypto {
	MessageCrypto::for_test(&*KEY)
}

pub(super) fn data_dir() -> (tempfile::TempDir, PathBuf) {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	mailbox::ensure_defaults(&data, ACCOUNT).expect("defaults");
	// The search key is bound to the account identifier in its marker file,
	// which the directory store writes when it issues the identifier.
	let marker = data.join("accounts").join(ACCOUNT).join("account.id");
	fs::write(
		&marker,
		format!("{}\n", crate::directory_store::AccountId::new()),
	)
	.expect("marker");
	(dir, data)
}

pub(super) fn account_root(data: &Path) -> crate::util::path_component::AccountRoot {
	AccountName::new(ACCOUNT)
		.expect("account name")
		.root(data)
		.expect("account root")
}

fn body(word: &str) -> Vec<u8> {
	format!("From: a@example.org\r\nTo: b@example.org\r\nSubject: note\r\n\r\n{word} body text\r\n")
		.into_bytes()
}

pub(super) fn append(data: &Path, folder: &str, word: &str) -> Uuid {
	mailbox::append(data, ACCOUNT, folder, &[], &body(word), &crypto()).expect("append")
}

/// The ids the index (plus the not yet indexed queue) reports for `word`, or
/// `None` for a scan (the index is closed or damaged).
fn found(data: &Path, word: &str) -> Option<HashSet<Uuid>> {
	let root = account_root(data);
	query::text_candidates(&root, &crypto(), &[word])
}

/// [`found`] for a test where the index must be open: a closed index panics
/// with the marker files that closed it, so the failure says why.
fn indexed(data: &Path, word: &str) -> HashSet<Uuid> {
	let root = account_root(data);
	// Read before `Index::open`, which may itself discard a damaged index.
	let before = format!("{}; {}", marker_state(root.as_path()), header_state(&root));
	match Index::open(&root, &crypto()) {
		Err(error) => {
			panic!("the index of {ACCOUNT} cannot be opened: {error:?}; before: {before}")
		}
		Ok(None) => panic!(
			"the index of {ACCOUNT} is closed: {}; before open: {before}",
			marker_state(root.as_path())
		),
		Ok(Some(_)) => {}
	}
	query::text_candidates(&root, &crypto(), &[word]).unwrap_or_else(|| {
		panic!(
			"the open index of {ACCOUNT} gave a scan for {word}: {}",
			marker_state(root.as_path())
		)
	})
}

/// The flag and marker files that decide whether `Index::open` gives an index,
/// and each segment's size, frame count and whether its last frame is cut.
fn marker_state(root: &Path) -> String {
	let segments: Vec<String> = segments::list(root)
		.unwrap_or_default()
		.into_iter()
		.map(|number| {
			let bytes = segments::read(root, number).unwrap_or_default();
			let (frames, torn) = frame::split_frames(&bytes);
			format!(
				"segment {number}: {} bytes, {} frames, cut {torn}",
				bytes.len(),
				frames.len()
			)
		})
		.collect();
	format!(
		"flag on: {}, disabled: {}, initialised: {}, rebuild mark: {}, pending: {}; {}",
		enabled(),
		segments::marker_exists(root, segments::DISABLED),
		segments::marker_exists(root, segments::INITIALISED),
		segments::marker_exists(root, segments::REBUILD_MARK),
		rebuild::pending(root),
		segments.join(", "),
	)
}

/// The header of segment 0 on disk next to the header the keying of the
/// account expects for it, so a mismatch shows which field differs.
fn header_state(root: &crate::util::path_component::AccountRoot) -> String {
	let keying = match Keying::for_account(root, &crypto()) {
		Ok(keying) => keying,
		Err(error) => return format!("keying: {error:?}"),
	};
	let expected = frame::header(keying.sealed(), &keying.tag, 0);
	let on_disk = segments::read(root.as_path(), 0).unwrap_or_default();
	let shown = on_disk.len().min(frame::HEADER_LEN);
	format!(
		"expected header {expected:?}; on disk {:?}",
		&on_disk[..shown]
	)
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
	for entry in fs::read_dir(dir).expect("read index dir") {
		let path = entry.expect("dir entry").path();
		if path.is_dir() {
			files_under(&path, out);
		} else {
			out.push(path);
		}
	}
}

#[test]
fn a_deleted_message_is_no_longer_found_and_its_index_entry_is_dropped() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	let id = append(&data, "INBOX", WORD);
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	assert!(indexed(&data, WORD).contains(&id));

	queue::remove_for_account(&data, ACCOUNT, id);
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	assert!(!indexed(&data, WORD).contains(&id));
}

#[test]
fn a_crash_after_the_queue_is_read_loses_no_pending_entry() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	// A first pass builds the index, so the next pass reads the queue and does
	// not rebuild from the mailbox, which would find the message anyway.
	append(&data, "INBOX", "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	let id = append(&data, "INBOX", WORD);
	// The process dies after the queue is read and before the index is written.
	let root = account_root(&data);
	let taken = queue::take(root.as_path(), queue::Lane::Pending).expect("take");
	assert!(taken.iter().any(|queued| queued.id == id));

	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	assert!(indexed(&data, WORD).contains(&id));
}

#[test]
fn a_message_in_a_deleted_folder_is_no_longer_found() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	mailbox::create(&data, ACCOUNT, "Scratch").expect("create");
	let id = append(&data, "Scratch", WORD);
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	assert!(indexed(&data, WORD).contains(&id));

	mailbox::delete(&data, ACCOUNT, "Scratch", 0).expect("delete folder");
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("drain");
	assert!(!indexed(&data, WORD).contains(&id));
}

#[test]
fn the_index_files_on_disk_do_not_hold_the_plain_word() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	let id = append(&data, "INBOX", WORD);
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("drain");
	assert!(indexed(&data, WORD).contains(&id));

	let root = account_root(&data);
	let mut files = Vec::new();
	files_under(&index_dir(root.as_path()), &mut files);
	assert!(!files.is_empty(), "the index wrote no file");
	for file in files {
		let bytes = fs::read(&file).expect("read index file");
		assert!(
			!bytes
				.windows(WORD.len())
				.any(|window| window == WORD.as_bytes()),
			"plain word found in {}",
			file.display()
		);
	}
}

/// Append one message, index it, and damage the first byte of its segment.
/// Returns the id of the message and the root of the account.
fn indexed_then_damaged(data: &Path) -> (Uuid, crate::util::path_component::AccountRoot) {
	let id = append(data, "INBOX", WORD);
	indexer::drain_account(data, ACCOUNT, &crypto(), false).expect("drain");
	let root = account_root(data);
	let mut files = Vec::new();
	files_under(&index_dir(root.as_path()), &mut files);
	let segment = files
		.into_iter()
		.find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("seg"))
		.expect("a segment file");
	let mut bytes = fs::read(&segment).expect("read segment");
	bytes[0] = !bytes[0];
	fs::write(&segment, &bytes).expect("damage segment");
	(id, root)
}

#[test]
fn a_damaged_segment_does_not_fail_the_search() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	let (_id, root) = indexed_then_damaged(&data);

	// The damaged segment is set aside and the search scans the messages, so
	// the answer is the complete set (the scan is reported as `None`, the
	// caller then reads every message). The damage is noted for the next pass.
	assert!(
		found(&data, WORD).is_none(),
		"a damaged segment must not answer"
	);
	assert!(needs_rebuild(root.as_path()));
}

#[test]
fn a_damaged_segment_is_rebuilt_by_the_next_pass() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	let (id, root) = indexed_then_damaged(&data);

	assert!(
		found(&data, WORD).is_none(),
		"a damaged segment must not answer"
	);
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("second pass");

	assert!(
		!needs_rebuild(root.as_path()),
		"the pass must clear the rebuild mark"
	);
	let answer = indexed(&data, WORD);
	assert_eq!(answer, HashSet::from([id]), "the complete set of ids");
}

#[test]
fn with_the_index_off_no_file_is_written_and_no_index_is_opened() {
	let (_dir, data) = data_dir();
	let id = Uuid::now_v7();
	let root = account_root(&data);
	let keying = Keying::for_account(&root, &crypto()).expect("keying");
	let entries = [Entry::Indexed { id, text: WORD }];

	write_with(false, root.as_path(), &keying, &crypto(), &entries, None)
		.expect("write with flag off");

	let dir = index_dir(root.as_path());
	let mut files = Vec::new();
	if dir.exists() {
		files_under(&dir, &mut files);
	}
	assert!(files.is_empty(), "no index file may be written: {files:?}");

	let opened = open_with(false, root.as_path(), keying, crypto()).expect("open with flag off");
	assert!(opened.is_none(), "with the flag off a search is a scan");
}

#[cfg(unix)]
#[test]
fn a_mailbox_that_does_not_open_stays_owed_until_it_is_indexed() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	mailbox::create(&data, ACCOUNT, "Work").expect("mailbox");
	let id = append(&data, "Work", WORD);
	let root = account_root(&data);
	// A link where the messages belong is refused, so the mailbox does not open.
	let messages = mailbox::mailbox_dir(&data, ACCOUNT, "Work").expect("folder");
	let aside = messages.with_extension("aside");
	fs::rename(&messages, &aside).expect("aside");
	std::os::unix::fs::symlink(&aside, &messages).expect("link");

	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");
	assert!(rebuild::pending(root.as_path()), "the job stays owed");
	assert!(
		found(&data, WORD).is_none(),
		"the search reads every message"
	);

	fs::remove_file(&messages).expect("unlink");
	fs::rename(&aside, &messages).expect("back");
	assert!(
		indexed(&data, WORD).contains(&id),
		"the search reads the mailbox before the next try"
	);
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("early pass");
	assert!(
		rebuild::pending(root.as_path()),
		"no try before the wait ends"
	);

	let long_ago = std::time::SystemTime::now() - 2 * missed::RETRY;
	fs::File::options()
		.write(true)
		.open(index_dir(root.as_path()).join(missed::NAMES))
		.and_then(|file| file.set_modified(long_ago))
		.expect("age the note");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("retry");
	assert!(!rebuild::pending(root.as_path()), "the job finished");
	assert!(indexed(&data, WORD).contains(&id), "the message is indexed");
}

#[cfg(unix)]
#[test]
fn folders_that_cannot_be_listed_leave_the_rebuild_owed() {
	use std::os::unix::fs::PermissionsExt;

	let (_dir, data) = data_dir();
	set_enabled(true);
	mailbox::create(&data, ACCOUNT, "Work").expect("mailbox");
	let id = append(&data, "Work", WORD);
	let root = account_root(&data);
	let folders = data.join("accounts").join(ACCOUNT).join("folders");
	let mode = |mode| fs::set_permissions(&folders, fs::Permissions::from_mode(mode));
	mode(0o000).expect("close");
	// A user the mode does not stop, such as root, cannot run this case.
	if fs::read_dir(&folders).is_ok() {
		mode(0o755).expect("open");
		return;
	}

	let drained = indexer::drain_account(&data, ACCOUNT, &crypto(), false);
	mode(0o755).expect("open");
	assert!(drained.is_err(), "the pass reports the folders");
	assert!(rebuild::pending(root.as_path()), "the job stays owed");
	assert!(
		found(&data, WORD).is_none(),
		"the search reads every message"
	);

	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("next pass");
	assert!(!rebuild::pending(root.as_path()), "the job finished");
	assert!(indexed(&data, WORD).contains(&id), "the message is indexed");
}

#[cfg(unix)]
#[test]
fn a_message_that_could_not_be_read_stays_a_candidate() {
	use std::os::unix::fs::PermissionsExt as _;

	let (_dir, data) = data_dir();
	let id = append(&data, "INBOX", WORD);
	let root = account_root(&data);
	let mut eml = Vec::new();
	files_under(root.as_path(), &mut eml);
	let eml = eml
		.into_iter()
		.find(|path| path.ends_with(format!("{id}.eml")))
		.expect("the stored message");
	// Only the rebuild speaks for the message: nothing is left queued.
	queue::take(root.as_path(), queue::Lane::Pending).expect("take");
	queue::finish(root.as_path(), queue::Lane::Pending).expect("finish");
	fs::set_permissions(&eml, fs::Permissions::from_mode(0o000)).expect("lock the message");

	rebuild::request(root.as_path()).expect("request");
	rebuild::run(&data, &root, &crypto(), usize::MAX).expect("rebuild");
	fs::set_permissions(&eml, fs::Permissions::from_mode(0o600)).expect("unlock the message");

	assert!(indexed(&data, WORD).contains(&id));
}

/// The files of the index folder with their contents.
fn index_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
	let mut paths = Vec::new();
	files_under(&index_dir(root), &mut paths);
	paths
		.into_iter()
		.map(|path| {
			let bytes = fs::read(&path).expect("read");
			(path, bytes)
		})
		.collect()
}

/// The candidates of an IMAP `SEARCH BODY`, `None` for a scan.
fn imap_found(data: &Path, present: &[Uuid]) -> Option<HashSet<Uuid>> {
	let criteria = [crate::imap::command::SearchKey::Body(WORD.to_string())];
	query::imap_candidates(&account_root(data), &crypto(), &criteria, present)
}

#[test]
fn no_damaged_file_of_the_index_hides_a_message() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	let mut all = vec![append(&data, "INBOX", WORD), append(&data, "INBOX", WORD)];
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	// One more that only the queue knows of.
	all.push(append(&data, "INBOX", WORD));
	let root = account_root(&data);
	let inspection = rebuild::inspect(&root, &crypto()).expect("inspect");
	assert!(!inspection.damaged, "a sound index is not reported damaged");
	assert_eq!(inspection.messages, 2);

	let saved = index_files(root.as_path());
	assert!(saved.len() > 2, "segment, manifest and markers");
	for (target, bytes) in &saved {
		let mut zeroed = bytes.clone();
		let header = zeroed.len().min(16);
		zeroed[..header].fill(0);
		let cut = bytes[..bytes.len() / 2].to_vec();
		for damage in [None, Some(cut), Some(zeroed)] {
			for (path, _) in index_files(root.as_path()) {
				fs::remove_file(path).expect("clear");
			}
			for (path, bytes) in &saved {
				fs::write(path, bytes).expect("restore");
			}
			match &damage {
				Some(bytes) => fs::write(target, bytes).expect("damage"),
				None => fs::remove_file(target).expect("delete"),
			}
			if let Some(found) = imap_found(&data, &all) {
				for id in &all {
					assert!(found.contains(id), "{target:?} damaged: {damage:?}");
				}
			}
		}
	}
}

#[test]
fn a_mailbox_that_did_not_open_is_still_owed_after_a_discard() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	mailbox::create(&data, ACCOUNT, "Work").expect("mailbox");
	let id = append(&data, "Work", WORD);
	let root = account_root(&data);
	let messages = mailbox::mailbox_dir(&data, ACCOUNT, "Work").expect("folder");
	let aside = messages.with_extension("aside");
	fs::rename(&messages, &aside).expect("aside");
	std::os::unix::fs::symlink(&aside, &messages).expect("link");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");

	super::discard(root.as_path()).expect("discard");
	assert_eq!(
		missed::names(root.as_path()).expect("names"),
		vec!["Work".to_string()]
	);
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	assert!(rebuild::pending(root.as_path()), "the job stays owed");
	assert!(
		imap_found(&data, &[id]).is_none_or(|found| found.contains(&id)),
		"the message is found meanwhile"
	);

	fs::remove_file(&messages).expect("unlink");
	fs::rename(&aside, &messages).expect("back");
	let long_ago = std::time::SystemTime::now() - 2 * missed::RETRY;
	fs::File::options()
		.write(true)
		.open(index_dir(root.as_path()).join(missed::NAMES))
		.and_then(|file| file.set_modified(long_ago))
		.expect("age the note");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("retry");
	assert!(!rebuild::pending(root.as_path()), "the job finished");
	assert!(indexed(&data, WORD).contains(&id), "the message is indexed");
}

/// The records every segment of the account holds.
fn records(root: &Path) -> usize {
	super::segments::list(root)
		.expect("list")
		.into_iter()
		.map(|number| {
			let bytes = super::segments::read(root, number).expect("read");
			super::frame::split_frames(&bytes).0.len()
		})
		.sum()
}

#[test]
fn the_pass_that_records_a_deletion_can_drop_the_words() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	// The first build runs over an empty account, so each message below has
	// one record and only one of the three is dead.
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first build");
	let gone = append(&data, "INBOX", WORD);
	append(&data, "INBOX", WORD);
	append(&data, "INBOX", WORD);
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	let root = account_root(&data);
	assert_eq!(records(root.as_path()), 3);
	queue::remove_for_account(&data, ACCOUNT, gone);
	indexer::drain_account(&data, ACCOUNT, &crypto(), true).expect("compacting pass");
	// One message of three is dead: less than half, and still dropped.
	assert_eq!(records(root.as_path()), 2);
}

#[test]
fn turning_the_index_off_in_the_configuration_removes_what_was_built() {
	let (_dir, data) = data_dir();
	set_enabled(true);
	append(&data, "INBOX", WORD);
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	let root = account_root(&data);
	rebuild::purge_all(&data);
	let left = rebuild::entries(root.as_path()).expect("entries");
	assert!(
		left.iter().all(|name| name.ends_with(".lock")),
		"left: {left:?}"
	);
}

//! The rebuild of one account's index: a job that asks for it, a persisted list
//! of the messages it must cover, a run in bounded passes that resumes from its
//! checkpoint, the inspection that `epistle search status` reports, and the
//! per-account switch.
//!
//! Files under `<index dir>/`: `rebuild.job` (the job id), `rebuild.list` (one
//! `<id> <mailbox>` line per message, written once when the job starts) and
//! `rebuild.state` (how many lines are done, written after each batch). A
//! search covers the messages after the checkpoint itself, so an unfinished
//! rebuild still answers completely. A mailbox that does not open is noted (see
//! `missed`) and the job stays owed until its messages are listed.

use std::path::Path;

use uuid::Uuid;

use super::frame::{self, Payload};
use super::indexer::{self, Pace};
use super::missed;
use super::queue::{self, Queued};
use super::segments::{self, DISABLED, INITIALISED, REBUILD_MARK, TOO_LARGE};
use super::turns;
use super::{MessageKey, SearchError};
use crate::storage::MessageCrypto;
use crate::util::fs_walk::{rooted, rooted_write};

const JOB: &str = "rebuild.job";
const STATE: &str = "rebuild.state";
const LIST: &str = "rebuild.list";
/// Messages per index write, so one fsync covers a batch.
const BATCH: usize = 500;
/// A list of a pending rebuild longer than this is not read by a search, which
/// scans instead: about 10,000 lines of an identifier and a mailbox name.
#[cfg(not(test))]
const MAX_SEARCHED_LIST: u64 = 640 * 1024;
#[cfg(test)]
const MAX_SEARCHED_LIST: u64 = 2 * 1024;

#[cfg(test)]
thread_local! {
	/// Reads of a rebuild list made by this thread.
	pub(super) static LIST_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What `epistle search status` reports about one account.
#[derive(Debug, Default, serde::Serialize)]
pub struct Inspection {
	/// Whether the index is on for the account.
	pub enabled: bool,
	/// Live messages in the index.
	pub messages: usize,
	/// Whether any segment exists.
	pub indexed: bool,
	/// Whether the index holds a message it cannot answer for.
	pub partial: bool,
	/// Whether the account is marked for a rebuild.
	pub needs_rebuild: bool,
	/// Whether a segment does not open or parse.
	pub damaged: bool,
	/// Whether the account holds more than an index may: it has none, and its
	/// searches read the messages.
	pub too_large: bool,
	/// Messages the index does not cover yet: queued, or not reached by the
	/// pending rebuild.
	pub behind: usize,
}

fn file(root: &Path, name: &str) -> std::path::PathBuf {
	segments::dir(root).join(name)
}

/// Ask for a rebuild of the account. Returns the job id.
///
/// # Errors
/// [`SearchError::Running`] with the running job's id when one is pending.
pub fn request(root: &Path) -> Result<String, SearchError> {
	// Asking again is the way out of "too large", after mail was removed.
	segments::remove(root, TOO_LARGE)?;
	let Some(_turn) = turns::open(root)? else {
		return Err(
			std::io::Error::other("the search index of this account is off or gone").into(),
		);
	};
	let id = Uuid::now_v7().to_string();
	if rooted_write::create_if_absent(root, &file(root, JOB), id.as_bytes())? {
		return Ok(id);
	}
	let running = rooted::read_to_string(root, file(root, JOB)).unwrap_or_default();
	Err(SearchError::Running(running.trim().to_string()))
}

/// Whether a rebuild job is pending for the account.
#[must_use]
pub fn pending(root: &Path) -> bool {
	rooted_write::metadata(root, &file(root, JOB)).is_ok()
}

/// Whether the pending job has written the list of messages it covers.
pub(super) fn listed(root: &Path) -> bool {
	rooted_write::metadata(root, &file(root, LIST)).is_ok()
}

/// The messages a pending rebuild has not reached yet: a search scans them as
/// well as the index. Empty when no job is pending.
///
/// # Errors
/// When the list cannot be read.
pub fn uncovered(root: &Path) -> Result<Vec<MessageKey>, SearchError> {
	if !pending(root) {
		return Ok(Vec::new());
	}
	let Some(messages) = read_list(root)? else {
		return Ok(Vec::new());
	};
	let done = read_position(root, messages.len())?;
	Ok(messages[done..].iter().map(|queued| queued.id).collect())
}

/// Whether the pending job's list is too long for a search to read, told by
/// the size of the file.
pub(super) fn too_long_to_read(root: &Path) -> bool {
	pending(root)
		&& rooted_write::metadata(root, &file(root, LIST))
			.is_ok_and(|list| list.len() > MAX_SEARCHED_LIST)
}

/// Whether the account holds more than an index may.
#[must_use]
pub fn too_large(root: &Path) -> bool {
	segments::marker_exists(root, TOO_LARGE)
}

/// Whether the account holds index files, whatever the key.
#[must_use]
pub fn has_segments(root: &Path) -> bool {
	segments::list(root).is_ok_and(|numbers| !numbers.is_empty())
}

/// The final state of an account that does not fit: no index, no job and no
/// queue, so no words of its mail are kept, until a rebuild is asked for.
pub(super) fn give_up(root: &Path) -> Result<(), SearchError> {
	{
		let _turn = turns::take(root)?;
		segments::put_marker(root, TOO_LARGE)?;
	}
	wipe(root, &[DISABLED, TOO_LARGE])
}

fn read_list(root: &Path) -> Result<Option<Vec<Queued>>, SearchError> {
	#[cfg(test)]
	LIST_READS.set(LIST_READS.get() + 1);
	match rooted::read(root, file(root, LIST)) {
		Ok(bytes) => Ok(Some(queue::parse(&bytes))),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(error.into()),
	}
}

fn write_list(root: &Path, messages: &[Queued]) -> Result<(), SearchError> {
	let mut text = String::new();
	for queued in messages {
		text.push_str(&format!("{} {}\n", queued.id, queued.mailbox));
	}
	rooted_write::write_atomic(root, &file(root, LIST), text.as_bytes())?;
	Ok(())
}

/// The checkpoint of a list of `len` messages. A position past the end is
/// damaged state and counts as 0: indexing a message twice does no harm, but a
/// message left out is never found.
fn read_position(root: &Path, len: usize) -> Result<usize, SearchError> {
	let position: usize = match rooted::read_to_string(root, file(root, STATE)) {
		Ok(text) => text.trim().parse().unwrap_or(0),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
		Err(error) => return Err(error.into()),
	};
	Ok(if position > len { 0 } else { position })
}

fn write_position(root: &Path, position: usize) -> Result<(), SearchError> {
	rooted_write::write_atomic(root, &file(root, STATE), position.to_string().as_bytes())?;
	Ok(())
}

/// Run the pending job for at most `budget` messages in this call, resuming
/// from the checkpoint. Returns true when the job finished.
///
/// # Errors
/// When a file cannot be read or written, or a batch cannot be indexed.
pub fn run(
	data_dir: &Path,
	root: &crate::util::path_component::AccountRoot,
	crypto: &MessageCrypto,
	budget: usize,
) -> Result<bool, SearchError> {
	run_until(
		data_dir,
		root,
		crypto,
		budget,
		&mut Pace::default(),
		&|| false,
	)
}

/// [`run`] that returns between two messages once `stop` answers yes, with
/// the checkpoint where it was. The messages are paced with `pace`, the
/// caller's window: the indexer loop passes the one it owns.
pub(super) fn run_until(
	data_dir: &Path,
	root: &crate::util::path_component::AccountRoot,
	crypto: &MessageCrypto,
	budget: usize,
	pace: &mut Pace,
	stop: &dyn Fn() -> bool,
) -> Result<bool, SearchError> {
	let keying = super::Keying::for_account(root, crypto)?;
	run_at(
		data_dir,
		root.as_path(),
		root.name(),
		&keying,
		crypto,
		Hold { budget, pace, stop },
	)
}

/// What holds one call of a rebuild back.
pub(super) struct Hold<'a> {
	/// The most messages this call indexes.
	pub(super) budget: usize,
	/// The window the messages are paced with.
	pub(super) pace: &'a mut Pace,
	/// Ends the call between two messages once it answers yes.
	pub(super) stop: &'a dyn Fn() -> bool,
}

/// [`run`] for an index directory `path` of the account `account`, under `keying`.
pub(super) fn run_at(
	data_dir: &Path,
	path: &Path,
	account: &str,
	keying: &super::Keying,
	crypto: &MessageCrypto,
	hold: Hold<'_>,
) -> Result<bool, SearchError> {
	let Hold { budget, pace, stop } = hold;
	if missed::idle(path) {
		return Ok(false);
	}
	// What is read from here on is published only at this generation.
	let Some(mut epoch) = super::epoch(path)? else {
		return Ok(false);
	};
	let (mut messages, mut at) = match read_list(path)? {
		Some(messages) => {
			let at = read_position(path, messages.len())?;
			(messages, at)
		}
		None => {
			// A fresh start: the old segments are not what the list covers.
			super::discard(path)?;
			let Some(fresh) = super::epoch(path)? else {
				return Ok(false);
			};
			epoch = fresh;
			let (messages, unread) = list_messages(data_dir, account, crypto)?;
			let Some(_turn) = turns::open_at(path, epoch)? else {
				return Ok(false);
			};
			// Before the list: from the list on, a search uses the index.
			missed::write(path, &unread)?;
			write_list(path, &messages)?;
			write_position(path, 0)?;
			(messages, 0)
		}
	};
	if !retry_missed(data_dir, path, account, crypto, &mut messages, epoch)? {
		return Ok(false);
	}
	let mut left = budget;
	let mut restarted = false;
	while at < messages.len() && left > 0 {
		let end = (at + BATCH).min(messages.len()).min(at + left);
		let key = keying.filter_key(crypto)?;
		let mut entries = Vec::with_capacity(end - at);
		for queued in &messages[at..end] {
			pace.one(stop);
			if stop() {
				return Ok(false);
			}
			let read = indexer::read_text(data_dir, account, crypto, queued);
			entries.extend(indexer::payload_of(queued.id, read, &key));
		}
		match super::write_payloads_since(path, keying, crypto, &entries, epoch) {
			Ok(true) => {}
			Ok(false) => return Ok(false),
			Err(SearchError::Damaged) if !restarted => {
				// The segments are set aside and the pass starts again from the
				// first message; a second damage in the same pass is an error.
				restarted = true;
				super::discard(path)?;
				let Some(fresh) = super::epoch(path)? else {
					return Ok(false);
				};
				epoch = fresh;
				let Some(_turn) = turns::open_at(path, epoch)? else {
					return Ok(false);
				};
				write_list(path, &messages)?;
				at = 0;
				write_position(path, 0)?;
				continue;
			}
			Err(error) => return Err(error),
		}
		left -= end - at;
		at = end;
		let Some(_turn) = turns::open_at(path, epoch)? else {
			return Ok(false);
		};
		write_position(path, at)?;
	}
	if at < messages.len() {
		return Ok(false);
	}
	let Some(_turn) = turns::open_at(path, epoch)? else {
		return Ok(false);
	};
	if !missed::names(path)?.is_empty() {
		segments::put_marker(path, missed::WAITING)?;
		return Ok(false);
	}
	segments::put_marker(path, INITIALISED)?;
	segments::remove(path, REBUILD_MARK)?;
	for name in [STATE, LIST, JOB] {
		segments::remove(path, name)?;
	}
	Ok(true)
}

/// Every message of the account, mailbox by mailbox, and the names of the
/// mailboxes that did not open.
fn list_messages(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
) -> std::io::Result<(Vec<Queued>, Vec<String>)> {
	let mut out = Vec::new();
	let mut unread = Vec::new();
	for mailbox in crate::imap::mailbox::try_list(data_dir, account)? {
		if !read_mailbox(data_dir, account, &mailbox, crypto, &mut out) {
			unread.push(mailbox);
		}
	}
	Ok((out, unread))
}

/// Add the messages of `mailbox` to `out`. False when it does not open.
pub(super) fn read_mailbox(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	crypto: &MessageCrypto,
	out: &mut Vec<Queued>,
) -> bool {
	let Ok(snapshot) = crate::imap::mailbox::Snapshot::open(data_dir, account, mailbox, crypto)
	else {
		return false;
	};
	out.extend(snapshot.messages().map(|message| Queued {
		id: message.id(),
		mailbox: mailbox.to_string(),
	}));
	true
}

/// When the wait is over, try the mailboxes noted as not opening and add what
/// they hold to the list. False when one is gone under its name (renamed or
/// removed): the pass then starts over.
fn retry_missed(
	data_dir: &Path,
	path: &Path,
	account: &str,
	crypto: &MessageCrypto,
	messages: &mut Vec<Queued>,
	epoch: Uuid,
) -> Result<bool, SearchError> {
	let names = missed::names(path)?;
	if names.is_empty() || !missed::due(path) {
		return Ok(true);
	}
	let mut unread = Vec::new();
	let listed = messages.len();
	let present = crate::imap::mailbox::try_list(data_dir, account)?;
	for mailbox in names {
		if !present.contains(&mailbox) {
			if let Some(_turn) = turns::open_at(path, epoch)? {
				forget(path)?;
			}
			return Ok(false);
		}
		if !read_mailbox(data_dir, account, &mailbox, crypto, messages) {
			unread.push(mailbox);
		}
	}
	let Some(_turn) = turns::open_at(path, epoch)? else {
		return Ok(false);
	};
	if messages.len() > listed {
		write_list(path, messages)?;
	}
	// After the list: a search that no longer sees a name sees its ids there.
	missed::write(path, &unread)?;
	segments::remove(path, missed::WAITING)?;
	Ok(true)
}

/// Removes the position and the list of an interrupted pass, so the next pass
/// lists the messages again. The job marker stays: the pass is still owed. So
/// do the names of the mailboxes that did not open, until a listing replaces
/// them.
pub(super) fn forget(root: &Path) -> Result<(), SearchError> {
	for name in [STATE, LIST, missed::WAITING] {
		segments::remove(root, name)?;
	}
	Ok(())
}

/// Whether the account's index has been built at least once.
#[must_use]
pub fn is_built(root: &Path) -> bool {
	segments::marker_exists(root, INITIALISED)
}

/// Whether the account's index is switched off.
#[must_use]
pub fn is_disabled(root: &Path) -> bool {
	segments::marker_exists(root, DISABLED)
}

/// Turn the index on or off for the account. Off writes the marker and removes
/// the index files, the queues and the rebuild state. On removes the marker and
/// asks for a rebuild.
///
/// # Errors
/// When a file cannot be written or removed.
pub fn set_account(root: &Path, on: bool) -> Result<(), SearchError> {
	rooted_write::create_dir_all(root, &segments::dir(root))?;
	if on {
		segments::remove(root, DISABLED)?;
		match request(root) {
			Ok(_) | Err(SearchError::Running(_)) => Ok(()),
			Err(error) => Err(error),
		}
	} else {
		{
			// Under the turn, so a publication is either before the removal
			// below or sees the marker.
			let _turn = turns::take(root)?;
			segments::put_marker(root, DISABLED)?;
		}
		wipe(root, &[DISABLED])
	}
}

/// Remove everything the account's index folder holds but the markers in
/// `keep` and the lock files. The caller has stopped new publications.
fn wipe(root: &Path, keep: &[&str]) -> Result<(), SearchError> {
	{
		let _turn = turns::take(root)?;
		let _changing = turns::changing(root);
		for name in entries(root)? {
			if !keep.contains(&name.as_str()) && name != turns::LOCK && !queue::owns(&name) {
				segments::remove(root, &name)?;
			}
		}
	}
	// The queue lock is taken before the turn elsewhere, never inside it.
	queue::clear(root)
}

/// The file names in the account's index folder.
pub(super) fn entries(root: &Path) -> Result<Vec<String>, SearchError> {
	match rooted::read_dir(root, segments::dir(root)) {
		Ok(entries) => Ok(entries
			.flatten()
			.filter_map(|entry| entry.file_name().into_string().ok())
			.collect()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
		Err(error) => Err(error.into()),
	}
}

/// Remove what was built for every account, for a server started with
/// `[search] index = false`. An account's `disabled` marker stays. A failure
/// is logged and the other accounts are still cleared.
pub fn purge_all(data_dir: &Path) {
	for account in indexer::list_accounts(data_dir) {
		let Ok(name) = crate::util::path_component::AccountName::new(&account) else {
			continue;
		};
		let cleared = name
			.root(data_dir)
			.map_err(SearchError::from)
			.and_then(|root| {
				if segments::dir(root.as_path()).is_dir() {
					wipe(root.as_path(), &[DISABLED])?;
				}
				Ok(())
			});
		if let Err(error) = cleared {
			tracing::warn!(
				event = "search.purge_failed",
				account = %crate::log_id::account(&account),
				%error,
				"the search index of this account could not be removed"
			);
		}
	}
}

/// What the index of the account holds. Reads the index files only, never a
/// message body.
///
/// # Errors
/// When a segment cannot be read.
pub fn inspect(
	root: &crate::util::path_component::AccountRoot,
	crypto: &MessageCrypto,
) -> Result<Inspection, SearchError> {
	let path = root.as_path();
	let keying = super::Keying::for_account(root, crypto)?;
	let (epoch, incomplete) = match turns::verify_settled(path) {
		Ok(manifest) => (manifest.map(|manifest| manifest.epoch), false),
		Err(SearchError::Damaged) => (None, true),
		Err(error) => return Err(error),
	};
	// Segments carry the generation they were written for.
	let keying = keying.at(epoch.unwrap_or_else(uuid::Uuid::nil));
	let numbers = segments::list(path)?;
	let mut report = Inspection {
		enabled: super::enabled() && !is_disabled(path),
		indexed: !numbers.is_empty(),
		needs_rebuild: segments::marker_exists(path, REBUILD_MARK),
		damaged: incomplete,
		too_large: too_large(path),
		..Inspection::default()
	};
	let mut seen = std::collections::HashSet::new();
	for &number in numbers.iter().rev().filter(|_| !incomplete) {
		if !segments::header_matches(path, number, &keying)? {
			report.damaged = true;
			break;
		}
		let bytes = segments::read(path, number)?;
		for &(record, body) in frame::split_frames(&bytes).0.iter().rev() {
			match segments::open_body(&keying, crypto, number, record, body) {
				Ok(Payload::Incomplete) => report.partial = true,
				Ok(Payload::Tombstone { id }) => {
					seen.insert(id);
				}
				Ok(Payload::Always { id } | Payload::Indexed { id, .. }) => {
					if seen.insert(id) {
						report.messages += 1;
					}
				}
				Err(_) => report.damaged = true,
			}
		}
	}
	report.behind = queue::pending_ids(path)?.len() + uncovered(path)?.len();
	report.partial |= report.needs_rebuild || !is_built(path);
	Ok(report)
}

#[cfg(test)]
mod tests {
	use super::super::queue::Lane;
	use super::*;

	#[test]
	fn a_pass_over_a_damaged_account_clears_the_mark_and_marks_it_built() {
		let dir = tempfile::tempdir().expect("tempdir");
		let crypto = MessageCrypto::for_test(&crate::test_support::fixtures::bytes::<32>());
		super::super::set_enabled(true);
		let keying = super::super::Keying::for_binding(&crypto, "alice", "b-1").expect("keying");
		segments::set_marker(dir.path(), REBUILD_MARK).expect("mark");
		request(dir.path()).expect("job");
		let finished = run_at(
			dir.path(),
			dir.path(),
			"alice",
			&keying,
			&crypto,
			Hold {
				budget: 2_000,
				pace: &mut Pace::default(),
				stop: &|| false,
			},
		)
		.expect("pass");
		assert!(finished);
		assert!(!segments::marker_exists(dir.path(), REBUILD_MARK));
		assert!(is_built(dir.path()));
		assert!(!pending(dir.path()));
	}

	#[test]
	fn a_second_request_names_the_running_job() {
		let dir = tempfile::tempdir().expect("tempdir");
		let first = request(dir.path()).expect("first request");
		match request(dir.path()) {
			Err(SearchError::Running(id)) => assert_eq!(id, first),
			other => panic!("expected the running job, got {other:?}"),
		}
	}

	#[test]
	fn turning_off_removes_the_queues_and_turning_on_asks_for_a_rebuild() {
		let dir = tempfile::tempdir().expect("tempdir");
		super::super::set_enabled(true);
		queue::push(dir.path(), "a", Lane::Pending, Uuid::from_u128(1), "INBOX").expect("push");
		set_account(dir.path(), false).expect("off");
		assert!(is_disabled(dir.path()));
		assert!(
			queue::take(dir.path(), Lane::Pending)
				.expect("take")
				.is_empty()
		);
		set_account(dir.path(), true).expect("on");
		assert!(!is_disabled(dir.path()));
		assert!(pending(dir.path()));
	}
}

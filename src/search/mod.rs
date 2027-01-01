//! Full-text search index: a per-account, encrypted, rebuildable map from
//! folded trigrams to the messages that contain them.
//!
//! The index only proposes candidate messages. Every candidate is then checked
//! by the existing scan over its decoded text, and every message the index does
//! not cover (queued, or not yet rebuilt) is scanned as well, so a missing,
//! stale or wrong index changes how fast a search runs, never its result.
//!
//! ## Folding
//!
//! [`fold`] applies NFKD, drops combining marks, lowercases and turns each run
//! of whitespace into one space. Trigrams are taken over folded text.
//!
//! ## Storage and keys
//!
//! The index lives in `<account root>/.search-index/`. Records are sealed with
//! the key the account's writes use (its tenant key when it has one, see
//! `Keying`); the segment header names that key, and the AAD binds each
//! record to the account's stable identifier, so a rename keeps the index and a
//! copy to another account does not open. A header or key that does not match
//! discards the segments and marks the account for a rebuild.
//!
//! ## Self-repair
//!
//! A torn tail, a damaged segment or a discarded index marks the account for a
//! rebuild. The background pass runs it in bounded batches; until it is whole,
//! the search also scans the messages the rebuild has not reached yet, and
//! every message while the rebuild has not listed them. A mailbox the rebuild
//! could not open keeps the job owed and is read by each search.
//!
//! A plan is given only when nothing it read could have lost a record: the
//! queued ids are read before the segments, a segment that ends in a cut
//! record answers nothing, and neither does a search that overlaps a removal
//! or rewrite of segments.

#[cfg(test)]
mod bounds_tests;
#[cfg(test)]
mod edge_tests;
mod filter;
mod frame;
pub mod indexer;
#[cfg(test)]
mod key_tests;
#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod memory_tests;
mod missed;
#[cfg(test)]
mod pass_tests;
mod payload;
pub mod query;
pub mod queue;
#[cfg(test)]
mod race_tests;
pub(crate) mod readings;
pub mod rebuild;
mod segments;
#[cfg(test)]
mod tests;
mod turns;

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use ring::hmac;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use uuid::Uuid;

use crate::storage::{KeyOwner, MessageCrypto};
use crate::util::path_component::AccountRoot;
use frame::Payload;
pub(crate) use segments::Keying;

/// The id of a stored message, the same id the metadata index keys on.
pub type MessageKey = Uuid;

/// Three consecutive characters of folded text.
pub type Trigram = [char; 3];

/// A message whose searchable text is larger than this has no filter.
pub const MAX_INDEXED_BYTES: usize = 1024 * 1024;

/// Records one segment file may hold.
pub const RECORDS_PER_SEGMENT: usize = 1000;

/// Segments one account's index may hold: 200,000 records. An account past it
/// is left without an index.
pub const MAX_SEGMENTS: usize = 200;

#[cfg(test)]
thread_local! {
	/// The cap as this thread sees it, so one test can reach a small one.
	static SEGMENT_CAP: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_SEGMENTS) };
}

fn segment_cap() -> usize {
	#[cfg(test)]
	return SEGMENT_CAP.get();
	#[cfg(not(test))]
	MAX_SEGMENTS
}

/// Whether the index is on. `[search] index` sets it at boot; it is off by
/// default, and while it is off nothing is created, read or queued.
static ENABLED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
thread_local! {
	/// Segments a search of this thread read.
	static SEGMENT_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Records written to any index since the process started, for the metrics.
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Turn the index on or off for this process.
pub fn set_enabled(on: bool) {
	ENABLED.store(on, Ordering::Relaxed);
}

/// Whether the index is on.
#[must_use]
pub fn enabled() -> bool {
	ENABLED.load(Ordering::Relaxed)
}

/// Records written to the indexes of this process, the `epistle_search_messages`
/// gauge.
#[must_use]
pub fn written() -> u64 {
	WRITTEN.load(Ordering::Relaxed)
}

/// Why an index operation failed.
#[derive(Debug, thiserror::Error)]
pub enum SearchError {
	/// Reading, writing or sealing a segment failed.
	#[error("search index file: {0}")]
	Io(#[from] std::io::Error),
	/// The account already holds the most records an index may hold.
	#[error("search index is full")]
	Full,
	/// The account has no identifier yet (its directory appeared while the
	/// server ran). It is a wait, not a fault: another change gives it one.
	#[error("the account has no identifier yet")]
	NoIdentifier,
	/// No encryption key is loaded for the account's search index: a fault of
	/// the configuration, which lasts until the key is loaded.
	#[error("no encryption key is loaded for the search index")]
	NoKey,
	/// A segment does not open or parse. The caller scans.
	#[error("search index is damaged")]
	Damaged,
	/// A rebuild is pending; the string is its job id.
	#[error("a rebuild is already running, job {0}")]
	Running(String),
}

/// One change to an account's index.
pub enum Entry<'a> {
	/// The message with its searchable text. The text is not kept.
	Indexed {
		/// The message.
		id: MessageKey,
		/// The searchable text.
		text: &'a str,
	},
	/// The message could not be read: every search reads it directly.
	Unread {
		/// The message.
		id: MessageKey,
	},
	/// The message is gone or moved out of the account.
	Tombstone {
		/// The message.
		id: MessageKey,
	},
}

/// Fold `text` for matching: NFKD, combining marks dropped, lowercased, and
/// each run of whitespace turned into one space. No language list.
#[must_use]
pub fn fold(text: &str) -> String {
	// No text reaches the bound, so there is always an answer.
	fold_within(text, usize::MAX).unwrap_or_default()
}

/// [`fold`], or `None` as soon as the folded text passes `max` bytes.
fn fold_within(text: &str, max: usize) -> Option<String> {
	let mut folded = String::with_capacity(text.len().min(max));
	let mut in_space = false;
	for ch in text.nfkd().filter(|ch| !is_combining_mark(*ch)) {
		if ch.is_whitespace() {
			if !in_space {
				folded.push(' ');
				in_space = true;
			}
		} else {
			in_space = false;
			folded.extend(ch.to_lowercase());
		}
		if folded.len() > max {
			return None;
		}
	}
	Some(folded)
}

/// Every run of three consecutive characters of `folded`, in order. Empty when
/// `folded` has fewer than three characters.
#[must_use]
pub fn trigrams(folded: &str) -> Vec<Trigram> {
	let mut chars = folded.chars();
	let (Some(mut first), Some(mut second)) = (chars.next(), chars.next()) else {
		return Vec::new();
	};
	chars
		.map(|third| {
			let gram = [first, second, third];
			(first, second) = (second, third);
			gram
		})
		.collect()
}

/// The filter key of unsealed records: they are plain already, so a fixed key
/// hides nothing the files do not show.
fn plain_key() -> hmac::Key {
	hmac::Key::new(hmac::HMAC_SHA256, &[0u8; 32])
}

impl Keying {
	/// The keying of `root`: the key its writes use and its stable identifier.
	///
	/// # Errors
	/// [`SearchError::NoIdentifier`] when the account has no identifier file
	/// yet, [`SearchError::Io`] when the file is there but holds no identifier,
	/// and [`SearchError::NoKey`] when no key is loaded.
	pub(crate) fn for_account(
		root: &AccountRoot,
		crypto: &MessageCrypto,
	) -> Result<Self, SearchError> {
		let Some(id) = crate::directory_store::marker_id(root.data_dir(), root.name()) else {
			return Err(if Self::identifier_file_present(root) {
				SearchError::Io(std::io::Error::other("identifier file is unreadable"))
			} else {
				SearchError::NoIdentifier
			});
		};
		Self::build(crypto, root.name(), id.to_string())
	}

	/// The keying of `account` bound to `binding`, for tests.
	#[cfg(test)]
	pub(crate) fn for_binding(
		crypto: &MessageCrypto,
		account: &str,
		binding: &str,
	) -> Result<Self, SearchError> {
		Self::build(crypto, account, binding.to_string())
	}

	/// Whether the identifier file exists. `marker_id` answers no identifier
	/// both for a missing file and for one that cannot be read, so the two are
	/// told apart here. An error other than "not found" counts as present.
	fn identifier_file_present(root: &AccountRoot) -> bool {
		root.file("account.id").map_or(true, |path| {
			std::fs::symlink_metadata(path).map_or_else(
				|error| error.kind() != std::io::ErrorKind::NotFound,
				|_| true,
			)
		})
	}

	fn build(crypto: &MessageCrypto, account: &str, binding: String) -> Result<Self, SearchError> {
		if !crypto.enabled() {
			return Ok(Self {
				owner: None,
				binding,
				tag: [0; 16],
			});
		}
		let owner: KeyOwner = crypto
			.write_owner_for_account(account)
			.ok_or(SearchError::NoKey)?;
		let tag = crypto.key_tag(&owner).ok_or(SearchError::NoKey)?;
		Ok(Self {
			owner: Some(owner),
			binding,
			tag,
		})
	}

	/// The key the filters of these records are hashed with.
	fn filter_key(&self, crypto: &MessageCrypto) -> Result<hmac::Key, SearchError> {
		match &self.owner {
			None => Ok(plain_key()),
			Some(owner) => crypto
				.search_index_key(owner)
				.cloned()
				.ok_or(SearchError::NoKey),
		}
	}
}

/// Append `entries` to the index of `root`.
///
/// # Errors
/// [`SearchError::Full`] when the account is at its cap (a marker that keeps
/// searches complete is written first), or the key and identifier errors.
pub fn write(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	entries: &[Entry<'_>],
) -> Result<(), SearchError> {
	let keying = Keying::for_account(root, crypto)?;
	write_at(root.as_path(), &keying, crypto, entries)
}

/// [`write`] for an index directory and its keying.
pub(crate) fn write_at(
	root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	entries: &[Entry<'_>],
) -> Result<(), SearchError> {
	write_with(enabled(), root, keying, crypto, entries, None).map(|_| ())
}

#[cfg(test)]
/// [`write_at`] for entries read while the index was at generation `epoch`:
/// `false`, and nothing written, when the account was turned off or removed, or
/// its index discarded, since then.
pub(crate) fn write_since(
	root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	entries: &[Entry<'_>],
	epoch: Uuid,
) -> Result<bool, SearchError> {
	write_with(enabled(), root, keying, crypto, entries, Some(epoch))
}

/// The generation to read mail for, or `None` when nothing may be published.
pub(crate) fn epoch(root: &Path) -> Result<Option<Uuid>, SearchError> {
	let Some(_turn) = turns::open(root)? else {
		return Ok(None);
	};
	turns::current(root).map(Some)
}

/// Hold back every publication of the account while it is removed.
pub(crate) fn retire(root: &Path) -> impl Sized + use<> {
	turns::retire(root)
}

/// [`write_at`] with the flag that turns the index on passed in, so a test can
/// run it with the index off without touching the process-wide flag.
fn write_with(
	on: bool,
	root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	entries: &[Entry<'_>],
	expected: Option<Uuid>,
) -> Result<bool, SearchError> {
	if !on || segments::marker_exists(root, segments::DISABLED) {
		return Ok(false);
	}
	let key = keying.filter_key(crypto)?;
	let payloads: Vec<Payload> = entries
		.iter()
		.map(|entry| match entry {
			Entry::Indexed { id, text } => payload::payload_for(*id, text, &key),
			Entry::Unread { id } => Payload::Always { id: *id },
			Entry::Tombstone { id } => Payload::Tombstone { id: *id },
		})
		.collect();
	publish(root, keying, crypto, &payloads, expected)
}

/// [`write_since`] for records already built, one message at a time.
fn write_payloads_since(
	root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	payloads: &[Payload],
	epoch: Uuid,
) -> Result<bool, SearchError> {
	if !enabled() || segments::marker_exists(root, segments::DISABLED) {
		return Ok(false);
	}
	publish(root, keying, crypto, payloads, Some(epoch))
}

/// Publish `payloads` and count the messages among them.
fn publish(
	root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	payloads: &[Payload],
	expected: Option<Uuid>,
) -> Result<bool, SearchError> {
	if !segments::write(root, keying, crypto, payloads, expected)? {
		return Ok(false);
	}
	let indexed = payloads
		.iter()
		.filter(|payload| !matches!(payload, Payload::Tombstone { .. }))
		.count();
	WRITTEN.fetch_add(indexed as u64, Ordering::Relaxed);
	Ok(true)
}

/// The index of one account, opened for searching.
pub struct Index {
	root: std::path::PathBuf,
	keying: Keying,
	crypto: MessageCrypto,
	/// The [`turns::stable`] count the index was opened at.
	generation: u64,
	/// The generation on disk; `None` for an index with nothing in it.
	epoch: Option<Uuid>,
}

impl Index {
	/// Open the index of `root`. `None` when the index is off, has no segments,
	/// is not yet built, or is marked for a rebuild that no pass has started.
	/// A segment written under another key or mode is discarded and the account
	/// is marked for a rebuild.
	///
	/// # Errors
	/// When a file cannot be read, or the key or identifier is not available.
	pub fn open(root: &AccountRoot, crypto: &MessageCrypto) -> Result<Option<Index>, SearchError> {
		let keying = Keying::for_account(root, crypto)?;
		open_at(root.as_path(), keying, crypto.clone())
	}

	/// The messages whose filter may hold every trigram of `folded_needle`,
	/// newest first. The messages this index does not cover are not part of the
	/// answer: a caller that needs them must add them, as `query::plan` does.
	/// `None`
	/// means the caller must scan: the needle has fewer than three characters,
	/// an incomplete marker or a cut record is present, segments were removed
	/// or rewritten since the index was opened, or the search ran past
	/// `deadline` or past `cap` candidates.
	///
	/// # Errors
	/// [`SearchError::Damaged`] when a record does not open. The caller scans
	/// and marks the account for a rebuild.
	pub fn candidates(
		&self,
		folded_needle: &str,
		deadline: Instant,
		cap: usize,
	) -> Result<Option<Vec<MessageKey>>, SearchError> {
		self.scan(folded_needle, deadline, cap, &mut HashSet::new())
	}

	/// [`Index::candidates`] that also adds to `covered` every message the
	/// segments hold a record of. A message outside it is not answered for.
	fn scan(
		&self,
		folded_needle: &str,
		deadline: Instant,
		cap: usize,
		covered: &mut HashSet<MessageKey>,
	) -> Result<Option<Vec<MessageKey>>, SearchError> {
		let mut needle = trigrams(folded_needle);
		if needle.is_empty() {
			return Ok(None);
		}
		needle.sort_unstable();
		needle.dedup();
		// The probes are computed once per trigram of the needle; each filter
		// then needs only its own bit positions.
		let key = self.keying.filter_key(&self.crypto)?;
		let probes: Vec<filter::Probe> = needle
			.iter()
			.map(|gram| filter::probe(gram, &key))
			.collect();
		let sealed = self.keying.sealed();
		let mut seen: HashSet<MessageKey> = HashSet::new();
		let mut hits = Vec::new();
		for &number in segments::list(&self.root)?.iter().rev() {
			if Instant::now() >= deadline {
				return Ok(None);
			}
			#[cfg(test)]
			SEGMENT_SCANS.set(SEGMENT_SCANS.get() + 1);
			let bytes = match segments::read(&self.root, number) {
				Ok(bytes) => bytes,
				Err(SearchError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
					return Ok(None);
				}
				Err(error) => return Err(error),
			};
			if !frame::check_header(&bytes, sealed, &self.keying.tag, number) {
				return Err(SearchError::Damaged);
			}
			let (frames, torn) = frame::split_frames(&bytes);
			if torn {
				// An append in progress looks the same; only a record that
				// is still cut once no writer runs asks for a rebuild.
				if torn_tail(&self.root, number)? {
					segments::mark_rebuild(&self.root)?;
				}
				return Ok(None);
			}
			for &(record, body) in frames.iter().rev() {
				if Instant::now() >= deadline {
					return Ok(None);
				}
				let payload =
					segments::open_body(&self.keying, &self.crypto, number, record, body)?;
				let (id, matches) = match payload {
					Payload::Incomplete => return Ok(None),
					Payload::Tombstone { id } => {
						seen.insert(id);
						continue;
					}
					Payload::Always { id } => (id, true),
					Payload::Indexed { id, filter } => (id, filter::may_contain(&filter, &probes)),
				};
				if !seen.insert(id) {
					continue;
				}
				covered.insert(id);
				if matches {
					hits.push(id);
					if hits.len() > cap {
						return Ok(None);
					}
				}
			}
			crate::pause::at("search_segment_read", &self.root.display().to_string());
		}
		if turns::stable(&self.root) != Some(self.generation)
			|| self
				.epoch
				.is_some_and(|epoch| !turns::is_current(&self.root, epoch))
		{
			return Ok(None);
		}
		Ok(Some(hits))
	}
}

/// [`Index::open`] for an index directory and its keying.
pub(crate) fn open_at(
	root: &Path,
	keying: Keying,
	crypto: MessageCrypto,
) -> Result<Option<Index>, SearchError> {
	open_with(enabled(), root, keying, crypto)
}

/// [`open_at`] with the flag that turns the index on passed in. With `on` false
/// there is no index, so a search is a scan.
fn open_with(
	on: bool,
	root: &Path,
	keying: Keying,
	crypto: MessageCrypto,
) -> Result<Option<Index>, SearchError> {
	if !on || segments::marker_exists(root, segments::DISABLED) {
		return Ok(None);
	}
	let Some(generation) = turns::stable(root) else {
		return Ok(None);
	};
	let pending = rebuild::pending(root);
	let epoch = match turns::verify_settled(root) {
		Ok(manifest) => manifest.map(|manifest| manifest.epoch),
		Err(SearchError::Damaged) => {
			segments::mark_rebuild(root)?;
			tracing::warn!(
				event = "search.index_incomplete",
				"search index does not hold the segments it names; it is marked for a rebuild"
			);
			return Ok(None);
		}
		Err(error) => return Err(error),
	};
	let keying = epoch.map_or_else(|| keying.at(Uuid::nil()), |epoch| keying.at(epoch));
	let numbers = segments::list(root)?;
	for &number in &numbers {
		if !segments::header_matches(root, number, &keying)? {
			// Another process began a new generation: not a fault of it.
			if epoch.is_some_and(|epoch| !turns::is_current(root, epoch)) {
				return Ok(None);
			}
			discard(root)?;
			tracing::warn!(
				event = "search.index_discarded",
				reason = "header",
				"search index discarded; it will be rebuilt"
			);
			return Ok(None);
		}
	}
	let unusable = if pending {
		// A job that has not listed the messages says nothing about which of
		// them the segments hold.
		!rebuild::listed(root)
	} else {
		segments::marker_exists(root, segments::REBUILD_MARK)
			|| !segments::marker_exists(root, segments::INITIALISED)
	};
	if unusable {
		return Ok(None);
	}
	if let Some(&last) = numbers.last()
		&& torn_tail(root, last)?
	{
		segments::mark_rebuild(root)?;
		tracing::warn!(
			event = "search.index_torn",
			"search index ends in a cut record; it is marked for a rebuild"
		);
		return Ok(None);
	}
	Ok(Some(Index {
		root: root.to_path_buf(),
		keying,
		crypto,
		generation,
		epoch,
	}))
}

/// Whether segment `number` ends in a frame cut short, seen again with no
/// writer running.
fn torn_tail(root: &Path, number: u32) -> Result<bool, SearchError> {
	if !frame::split_frames(&segments::read(root, number)?).1 {
		return Ok(false);
	}
	let _turn = turns::take(root)?;
	Ok(frame::split_frames(&segments::read(root, number)?).1)
}

pub(crate) use segments::{DIR_NAME, DISABLED};

/// The directory the index of an account lives in, inside the account root.
#[must_use]
pub fn index_dir(root: &Path) -> std::path::PathBuf {
	segments::dir(root)
}

/// Delete every segment of the index of `root` and mark the account for a
/// rebuild, when it had an index. An account that never had one is left with
/// no folder and no marker. The background pass runs the rebuild; until then a
/// search scans.
///
/// # Errors
/// When a segment exists and cannot be removed, or the marker cannot be written.
pub fn discard(root: &Path) -> Result<(), SearchError> {
	let had_index =
		!segments::list(root)?.is_empty() || segments::marker_exists(root, segments::INITIALISED);
	let _turn = turns::take(root)?;
	let _changing = turns::changing(root);
	let indexed = segments::dir(root).is_dir();
	// Marked first, so an interrupted removal never leaves a ready index.
	if had_index {
		segments::put_marker(root, segments::REBUILD_MARK)?;
	}
	segments::discard(root)?;
	if indexed {
		turns::renew(root)?;
	}
	// The list and position of an interrupted rebuild cover the segments just
	// removed, so the next pass lists the messages again.
	rebuild::forget(root)?;
	Ok(())
}

/// Whether tombstones were written since the last compaction.
pub(crate) fn compaction_due(root: &Path) -> bool {
	segments::marker_exists(root, segments::COMPACT_DUE)
}

/// Whether the account is marked for a rebuild.
#[must_use]
pub fn needs_rebuild(root: &Path) -> bool {
	segments::marker_exists(root, segments::REBUILD_MARK)
}

/// Rewrite the segments that hold dead records. Returns how many.
///
/// # Errors
/// When a segment cannot be read or rewritten.
pub fn compact(root: &AccountRoot, crypto: &MessageCrypto) -> Result<usize, SearchError> {
	let keying = Keying::for_account(root, crypto)?;
	segments::compact(root.as_path(), &keying, crypto, &|| false)
}

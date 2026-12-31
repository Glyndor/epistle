//! The segment files of one account: listing, appending, compaction, discard,
//! and the marker files that say what state the index is in.
//!
//! Records are only ever appended to the last segment, and a segment that is
//! not the last one is rewritten only by [`compact`]. A segment a crash cut
//! short is never appended to again: the writer starts the next segment and
//! marks the account for a rebuild, which the background pass runs.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use super::frame::{self, Payload};
use super::{MessageKey, RECORDS_PER_SEGMENT, SearchError, segment_cap, turns};
use crate::storage::MessageCrypto;
use crate::util::fs_walk::{rooted, rooted_write};
use uuid::Uuid;

/// The directory of the index, inside the account root.
pub(crate) const DIR_NAME: &str = ".search-index";
/// The marker that asks for a rebuild. The background pass runs one.
pub(super) const REBUILD_MARK: &str = "needs-rebuild";
/// The marker of a switched-off index.
pub(crate) const DISABLED: &str = "disabled";
/// Marker of an account that holds more than an index may.
pub(super) const TOO_LARGE: &str = "too-large";
/// The marker of an index that a complete rebuild has written at least once.
pub(super) const INITIALISED: &str = "initialised";

/// Tombstones were written since the last compaction, so words of deleted
/// messages are still on disk.
pub(super) const COMPACT_DUE: &str = "compact-due";

/// How one account's records are keyed and bound.
#[derive(Clone, Debug)]
pub(crate) struct Keying {
	/// The key that seals the records; `None` when encryption is off.
	pub(super) owner: Option<crate::storage::KeyOwner>,
	/// The AAD binding: the account's stable identifier.
	pub(super) binding: String,
	/// The id of the key, written in each segment header.
	pub(super) tag: [u8; 16],
}

impl Keying {
	/// Whether the records are sealed.
	pub(super) fn sealed(&self) -> bool {
		self.owner.is_some()
	}

	/// The keying of one generation of the index: a segment of another
	/// generation does not match its header.
	pub(super) fn at(&self, epoch: Uuid) -> Keying {
		let mut tag = self.tag;
		for (byte, other) in tag.iter_mut().zip(epoch.as_bytes()) {
			*byte ^= other;
		}
		Keying {
			owner: self.owner.clone(),
			binding: self.binding.clone(),
			tag,
		}
	}
}

/// The index directory of `account_root`.
pub(super) fn dir(account_root: &Path) -> PathBuf {
	account_root.join(DIR_NAME)
}

fn segment_path(account_root: &Path, number: u32) -> PathBuf {
	dir(account_root).join(format!("segment-{number:08}.seg"))
}

fn parse_name(name: &str) -> Option<u32> {
	let digits = name.strip_prefix("segment-")?.strip_suffix(".seg")?;
	if digits.len() != 8 {
		return None;
	}
	digits.parse().ok()
}

/// The segment numbers present, ascending. No directory means none.
pub(super) fn list(account_root: &Path) -> Result<Vec<u32>, SearchError> {
	let entries = match rooted::read_dir(account_root, dir(account_root)) {
		Ok(entries) => entries,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error.into()),
	};
	let mut numbers: Vec<u32> = entries
		.flatten()
		.filter_map(|entry| entry.file_name().to_str().and_then(parse_name))
		.collect();
	numbers.sort_unstable();
	Ok(numbers)
}

/// The bytes of segment `number`.
pub(super) fn read(account_root: &Path, number: u32) -> Result<Vec<u8>, SearchError> {
	Ok(rooted::read(
		account_root,
		segment_path(account_root, number),
	)?)
}

/// Whether segment `number` starts with the header for `keying` and its own
/// number. Reads the header only.
pub(super) fn length(account_root: &Path, number: u32) -> Result<u64, SearchError> {
	Ok(rooted_write::metadata(account_root, &segment_path(account_root, number))?.len())
}

/// Delete one file of the index folder, a marker included. A missing file is
/// not an error.
pub(super) fn remove(account_root: &Path, name: &str) -> Result<(), SearchError> {
	match rooted_write::remove_file(account_root, &dir(account_root).join(name)) {
		Ok(()) => Ok(()),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
		Err(error) => Err(error.into()),
	}
}

pub(super) fn header_matches(
	account_root: &Path,
	number: u32,
	keying: &Keying,
) -> Result<bool, SearchError> {
	let mut file = rooted::open(account_root, segment_path(account_root, number))?;
	let mut head = [0u8; frame::HEADER_LEN];
	match file.read_exact(&mut head) {
		Ok(()) => Ok(frame::check_header(
			&head,
			keying.sealed(),
			&keying.tag,
			number,
		)),
		Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(false),
		Err(error) => Err(error.into()),
	}
}

/// Whether marker file `name` exists.
pub(super) fn marker_exists(account_root: &Path, name: &str) -> bool {
	rooted_write::metadata(account_root, &dir(account_root).join(name)).is_ok()
}

/// Create marker file `name`.
pub(super) fn set_marker(account_root: &Path, name: &str) -> Result<(), SearchError> {
	let Some(_turn) = turns::open(account_root)? else {
		return Ok(());
	};
	put_marker(account_root, name)
}

/// Write a marker while the turn is held.
pub(super) fn put_marker(account_root: &Path, name: &str) -> Result<(), SearchError> {
	rooted_write::write_atomic(account_root, &dir(account_root).join(name), b"")?;
	Ok(())
}

/// Mark the account for a rebuild. A search scans until the pass runs one.
pub(super) fn mark_rebuild(account_root: &Path) -> Result<(), SearchError> {
	set_marker(account_root, REBUILD_MARK)
}

/// Seal `plain` for `keying`, or return it unchanged in plain mode.
pub(super) fn seal(
	keying: &Keying,
	crypto: &MessageCrypto,
	plain: &[u8],
	aad: &[u8],
) -> std::io::Result<Vec<u8>> {
	match &keying.owner {
		None => Ok(plain.to_vec()),
		Some(owner) => crypto.seal_for_bound(owner, plain, aad),
	}
}

/// The payload of one stored body, opened with the key `keying` names.
pub(super) fn open_body(
	keying: &Keying,
	crypto: &MessageCrypto,
	segment: u32,
	number: u32,
	body: &[u8],
) -> Result<Payload, SearchError> {
	let plain = match keying.owner {
		None => body.to_vec(),
		Some(_) => crypto
			.decode_with_aad(body, &frame::aad(&keying.binding, segment, number))
			.map_err(|_| SearchError::Damaged)?,
	};
	frame::decode_payload(&plain).ok_or(SearchError::Damaged)
}

/// Append `payloads`, then fsync each file touched.
pub(super) fn write(
	account_root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	payloads: &[Payload],
	expected: Option<Uuid>,
) -> Result<bool, SearchError> {
	crate::pause::at("search_before_publish", &account_root.display().to_string());
	// The account may have been turned off or removed, or the index
	// discarded, since the caller read the mail.
	let Some(_turn) = turns::open(account_root)? else {
		return Ok(false);
	};
	let epoch = turns::current(account_root)?;
	if expected.is_some_and(|expected| expected != epoch) {
		return Ok(false);
	}
	let keying = keying.at(epoch);
	let written = write_locked(account_root, &keying, crypto, payloads, false);
	turns::record(account_root, epoch)?;
	written?;
	if payloads
		.iter()
		.any(|payload| matches!(payload, Payload::Tombstone { .. }))
	{
		put_marker(account_root, COMPACT_DUE)?;
	}
	Ok(true)
}

/// The segment being appended to: its number, the next record number, and how
/// many frames it holds.
type Cursor = (u32, u32, usize);

fn write_locked(
	account_root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	payloads: &[Payload],
	force: bool,
) -> Result<(), SearchError> {
	let numbers = list(account_root)?;
	// A segment at the cap holds the overflow marker and takes nothing else.
	if !force
		&& numbers
			.last()
			.is_some_and(|&last| last as usize >= segment_cap())
	{
		return Err(SearchError::Full);
	}
	let mut cursor = match open_last(account_root, &numbers, keying)? {
		Some(cursor) => cursor,
		None => start(
			account_root,
			keying,
			crypto,
			numbers.last().map_or(0, |last| last + 1),
			force,
		)?,
	};
	let mut pending = Vec::new();
	for payload in payloads {
		if cursor.2 >= RECORDS_PER_SEGMENT {
			flush(account_root, cursor.0, &pending)?;
			pending.clear();
			cursor = start(account_root, keying, crypto, cursor.0 + 1, force)?;
		}
		let (segment, next, count) = cursor;
		let aad = frame::aad(&keying.binding, segment, next);
		let body = seal(keying, crypto, &frame::encode_payload(payload), &aad)?;
		pending.extend(frame::frame(next, &body));
		cursor = (segment, next + 1, count + 1);
	}
	flush(account_root, cursor.0, &pending)
}

/// The last segment as a cursor, when it can take more records. A torn last
/// segment is closed and the account is marked for a rebuild; `None` returned.
fn open_last(
	account_root: &Path,
	numbers: &[u32],
	keying: &Keying,
) -> Result<Option<Cursor>, SearchError> {
	let Some(&last) = numbers.last() else {
		return Ok(None);
	};
	let bytes = read(account_root, last)?;
	if !frame::check_header(&bytes, keying.sealed(), &keying.tag, last) {
		return Err(SearchError::Damaged);
	}
	let (frames, torn) = frame::split_frames(&bytes);
	if torn {
		put_marker(account_root, REBUILD_MARK)?;
		return Ok(None);
	}
	if frames.len() >= RECORDS_PER_SEGMENT {
		return Ok(None);
	}
	let next = frames.last().map_or(0, |&(number, _)| number + 1);
	Ok(Some((last, next, frames.len())))
}

/// Create segment `number`, unless the cap of segments is reached. Segment
/// numbers are contiguous from zero, so `number` is also the count before it.
fn start(
	account_root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	number: u32,
	force: bool,
) -> Result<Cursor, SearchError> {
	if !force && number as usize >= segment_cap() {
		// The marker is written past the cap; it keeps every search on the scan.
		if let Err(error) = write_locked(account_root, keying, crypto, &[Payload::Incomplete], true)
		{
			tracing::warn!(
				event = "search.index_marker_failed",
				"the overflow marker could not be written: {error}"
			);
		}
		return Err(SearchError::Full);
	}
	let header = frame::header(keying.sealed(), &keying.tag, number);
	if !rooted_write::create_if_absent(account_root, &segment_path(account_root, number), &header)?
	{
		return Err(SearchError::Damaged);
	}
	Ok((number, 0, 0))
}

fn flush(account_root: &Path, number: u32, bytes: &[u8]) -> Result<(), SearchError> {
	if bytes.is_empty() {
		return Ok(());
	}
	let mut file = rooted_write::open_append(account_root, &segment_path(account_root, number))?;
	file.write_all(bytes)?;
	file.sync_data()?;
	Ok(())
}

/// Rewrite every segment that holds a dead record with only the live ones, so
/// the words of a deleted message leave the disk. Returns how many.
pub(super) fn compact(
	account_root: &Path,
	keying: &Keying,
	crypto: &MessageCrypto,
	stop: &dyn Fn() -> bool,
) -> Result<usize, SearchError> {
	let Some(_turn) = turns::open(account_root)? else {
		return Ok(0);
	};
	let Some(manifest) = turns::verify(account_root)? else {
		return Ok(0);
	};
	let keying = &keying.at(manifest.epoch);
	let numbers = list(account_root)?;
	// Pass one: the newest record of each message, and the oldest segment that
	// holds any record of it.
	let mut newest: HashMap<MessageKey, (u32, u32)> = HashMap::new();
	let mut oldest: HashMap<MessageKey, u32> = HashMap::new();
	for &segment in &numbers {
		if stop() {
			return Ok(0);
		}
		let bytes = read(account_root, segment)?;
		if !frame::check_header(&bytes, keying.sealed(), &keying.tag, segment) {
			return Err(SearchError::Damaged);
		}
		for (number, body) in frame::split_frames(&bytes).0 {
			let payload = open_body(keying, crypto, segment, number, body)?;
			if let Some(id) = payload_id(&payload) {
				oldest.entry(id).or_insert(segment);
				newest.insert(id, (segment, number));
			}
		}
	}
	// Pass two: keep what is live, rewrite what is mostly dead.
	let mut rewritten = 0;
	let mut changing = None;
	let mut stopped = false;
	for &segment in &numbers {
		// Between two segments: what is rewritten is recorded, the rest is due.
		if stop() {
			stopped = true;
			break;
		}
		let bytes = read(account_root, segment)?;
		let (frames, _) = frame::split_frames(&bytes);
		let mut kept = frame::header(keying.sealed(), &keying.tag, segment);
		let mut dead = 0;
		for &(number, body) in &frames {
			let keep = match open_body(keying, crypto, segment, number, body)? {
				Payload::Indexed { id, .. } | Payload::Always { id } => {
					newest.get(&id) == Some(&(segment, number))
				}
				Payload::Tombstone { id } => oldest.get(&id).is_some_and(|&first| first < segment),
				Payload::Incomplete => true,
			};
			if keep {
				kept.extend(frame::frame(number, body));
			} else {
				dead += 1;
			}
		}
		if dead > 0 {
			changing.get_or_insert_with(|| turns::changing(account_root));
			rooted_write::write_atomic(account_root, &segment_path(account_root, segment), &kept)?;
			rewritten += 1;
		}
	}
	turns::record(account_root, manifest.epoch)?;
	if !stopped {
		remove(account_root, COMPACT_DUE)?;
	}
	Ok(rewritten)
}

fn payload_id(payload: &Payload) -> Option<MessageKey> {
	match payload {
		Payload::Indexed { id, .. } | Payload::Always { id } | Payload::Tombstone { id } => {
			Some(*id)
		}
		Payload::Incomplete => None,
	}
}

/// Delete every segment of the account. A missing file is not an error. The
/// caller holds the turn.
pub(super) fn discard(account_root: &Path) -> Result<(), SearchError> {
	for number in list(account_root)? {
		match rooted_write::remove_file(account_root, &segment_path(account_root, number)) {
			Ok(()) => {}
			Err(error) if error.kind() == ErrorKind::NotFound => {}
			Err(error) => return Err(error.into()),
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_eight_digit_segment_names_are_segments() {
		assert_eq!(parse_name("segment-00000007.seg"), Some(7));
		assert_eq!(parse_name("segment-7.seg"), None);
		assert_eq!(parse_name("needs-rebuild"), None);
	}
}

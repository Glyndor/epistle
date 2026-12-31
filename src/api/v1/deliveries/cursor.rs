//! The cursor of a page of the delivery log: a day file and how much of it is
//! left to read.
//!
//! It is always sealed, under the key the queue's cursor uses, so a client
//! carries it without reading a position that counts the records of others.
//! It is good for as long as the process lives.

use super::super::queue::cursor::{open_bytes, seal_bytes};
use crate::storage::delivery_log::LogPosition;

/// What a marker starts with.
const PREFIX: &str = "d1.";

/// What the sealed bytes are bound to, so a marker of another use is refused.
const CONTEXT: &[u8] = b"epistle delivery cursor v1";

/// The marker of `position`: the offset, then the name of the day file.
pub(super) fn seal(position: &LogPosition) -> Option<String> {
	let mut plain = position.offset.to_le_bytes().to_vec();
	plain.extend_from_slice(position.file.as_bytes());
	seal_bytes(PREFIX, CONTEXT, &plain)
}

/// The position a marker carries; `None` for a cursor this process did not
/// seal.
pub(super) fn open(cursor: &str) -> Option<LogPosition> {
	let plain = open_bytes(PREFIX, CONTEXT, cursor)?;
	let (offset, file) = plain.split_first_chunk::<8>()?;
	Some(LogPosition {
		offset: u64::from_le_bytes(*offset),
		file: String::from_utf8(file.to_vec()).ok()?,
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_marker_opens_to_its_position_and_does_not_show_it() {
		let position = LogPosition {
			file: "2023-11-14.jsonl".to_string(),
			offset: 4096,
		};
		let marker = seal(&position).expect("seal");
		assert_eq!(open(&marker), Some(position.clone()));
		// Sealed afresh each time: equal positions cannot be matched up.
		assert_ne!(seal(&position).expect("seal"), marker);
		let mut tampered = marker.into_bytes();
		let last = tampered.len() - 5;
		tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
		assert_eq!(open(std::str::from_utf8(&tampered).expect("utf8")), None);
	}
}

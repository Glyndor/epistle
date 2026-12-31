//! The bytes of a segment file: a header, then frames, one per record.
//!
//! A segment is a 17-byte header (magic, format version, a mode byte that is
//! 1 when the records are sealed and 0 when they are plain, and the segment
//! number), followed by frames: a little-endian u32 length, a little-endian
//! u32 record number, and the record body. The body is the sealed envelope of
//! the payload, or the payload itself in plain mode. The sealed AAD binds the
//! body to the account, the segment number and the record number.

use uuid::Uuid;

use super::MessageKey;

const MAGIC: &[u8; 8] = b"EPSRCHSG";
/// An index of another version does not open and is rebuilt. Raise it whenever
/// the indexed text grows, so that no index lacks a reading a search makes.
const VERSION: u32 = 3;
/// Bytes of the segment header: magic, version, mode, key tag, segment number.
pub(super) const HEADER_LEN: usize = 8 + 4 + 1 + 16 + 4;
/// Bytes before a frame's body: the length and the record number.
const FRAME_PREFIX: usize = 8;

const KIND_INDEXED: u8 = 0;
const KIND_ALWAYS: u8 = 1;
const KIND_TOMBSTONE: u8 = 2;
const KIND_INCOMPLETE: u8 = 3;

/// What one record says about one message, or about the account.
pub(super) enum Payload {
	/// The message is indexed by `filter`.
	Indexed { id: MessageKey, filter: Vec<u8> },
	/// The message is always a candidate: it has no filter.
	Always { id: MessageKey },
	/// The message is gone, or it moved: its older records no longer count.
	Tombstone { id: MessageKey },
	/// The account holds more messages than the index may. Searches scan.
	Incomplete,
}

/// The header of a segment with `number`. `tag` is the id of the key the
/// records are sealed under (all zeros in plain mode): a segment written under
/// another key does not open.
pub(super) fn header(sealed: bool, tag: &[u8; 16], number: u32) -> Vec<u8> {
	let mut out = Vec::with_capacity(HEADER_LEN);
	out.extend_from_slice(MAGIC);
	out.extend_from_slice(&VERSION.to_le_bytes());
	out.push(u8::from(sealed));
	out.extend_from_slice(tag);
	out.extend_from_slice(&number.to_le_bytes());
	out
}

/// Whether `bytes` opens as segment `number` under the given mode and key tag.
pub(super) fn check_header(bytes: &[u8], sealed: bool, tag: &[u8; 16], number: u32) -> bool {
	bytes.len() >= HEADER_LEN && bytes[..HEADER_LEN] == header(sealed, tag, number)[..]
}

/// One frame: length, record number, body.
pub(super) fn frame(number: u32, body: &[u8]) -> Vec<u8> {
	let length = (body.len() + 4) as u32;
	let mut out = Vec::with_capacity(FRAME_PREFIX + body.len());
	out.extend_from_slice(&length.to_le_bytes());
	out.extend_from_slice(&number.to_le_bytes());
	out.extend_from_slice(body);
	out
}

/// The complete frames of a segment as (record number, body), and whether the
/// bytes end in a frame cut short (a crash while it was written). `bytes` must
/// start with a valid header.
pub(super) fn split_frames(bytes: &[u8]) -> (Vec<(u32, &[u8])>, bool) {
	let mut frames = Vec::new();
	let mut at = HEADER_LEN;
	loop {
		let rest = &bytes[at..];
		if rest.is_empty() {
			return (frames, false);
		}
		if rest.len() < FRAME_PREFIX {
			return (frames, true);
		}
		let length = le32(&rest[0..4]) as usize;
		if length < 4 || rest.len() < 4 + length {
			return (frames, true);
		}
		frames.push((le32(&rest[4..8]), &rest[8..4 + length]));
		at += 4 + length;
	}
}

/// The additional authenticated data of the record `number` of `segment`. The
/// binding is the account's stable identifier, so a rename keeps the index.
pub(super) fn aad(binding: &str, segment: u32, number: u32) -> Vec<u8> {
	let mut out = b"epistle-search-index:".to_vec();
	out.extend_from_slice(binding.as_bytes());
	out.extend_from_slice(&segment.to_be_bytes());
	out.extend_from_slice(&number.to_be_bytes());
	out
}

/// The plain bytes of a payload.
pub(super) fn encode_payload(payload: &Payload) -> Vec<u8> {
	let mut out = Vec::new();
	match payload {
		Payload::Indexed { id, filter } => {
			out.push(KIND_INDEXED);
			out.extend_from_slice(id.as_bytes());
			out.extend_from_slice(&(filter.len() as u32).to_le_bytes());
			out.extend_from_slice(filter);
		}
		Payload::Always { id } => {
			out.push(KIND_ALWAYS);
			out.extend_from_slice(id.as_bytes());
		}
		Payload::Tombstone { id } => {
			out.push(KIND_TOMBSTONE);
			out.extend_from_slice(id.as_bytes());
		}
		Payload::Incomplete => {
			out.push(KIND_INCOMPLETE);
			out.extend_from_slice(Uuid::nil().as_bytes());
		}
	}
	out
}

/// The payload of plain bytes, or `None` when they are not one.
pub(super) fn decode_payload(bytes: &[u8]) -> Option<Payload> {
	let (&kind, rest) = bytes.split_first()?;
	let id_bytes = rest.get(..16)?;
	let id = Uuid::from_slice(id_bytes).ok()?;
	let tail = &rest[16..];
	match kind {
		KIND_INDEXED => {
			let length = le32(tail.get(..4)?) as usize;
			let filter = tail.get(4..)?;
			if id.is_nil()
				|| filter.len() != length
				|| !(super::filter::MIN_BYTES..=super::filter::MAX_BYTES).contains(&length)
			{
				return None;
			}
			Some(Payload::Indexed {
				id,
				filter: filter.to_vec(),
			})
		}
		KIND_ALWAYS if tail.is_empty() && !id.is_nil() => Some(Payload::Always { id }),
		KIND_TOMBSTONE if tail.is_empty() && !id.is_nil() => Some(Payload::Tombstone { id }),
		KIND_INCOMPLETE if tail.is_empty() && id.is_nil() => Some(Payload::Incomplete),
		_ => None,
	}
}

fn le32(bytes: &[u8]) -> u32 {
	let mut out = [0u8; 4];
	out.copy_from_slice(&bytes[..4]);
	u32::from_le_bytes(out)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_payload_round_trips() {
		let id = Uuid::from_u128(9);
		let filter = vec![1; super::super::filter::MIN_BYTES];
		let payload = Payload::Indexed {
			id,
			filter: filter.clone(),
		};
		let decoded = decode_payload(&encode_payload(&payload));
		assert!(matches!(decoded, Some(Payload::Indexed { filter: read, .. }) if read == filter));
	}

	#[test]
	fn an_indexed_record_with_a_nil_id_is_not_a_payload() {
		let mut bytes = vec![KIND_INDEXED];
		bytes.extend_from_slice(Uuid::nil().as_bytes());
		bytes.extend_from_slice(&(super::super::filter::MIN_BYTES as u32).to_le_bytes());
		bytes.extend(vec![1; super::super::filter::MIN_BYTES]);
		assert!(decode_payload(&bytes).is_none());
	}

	#[test]
	fn an_indexed_record_with_a_filter_shorter_than_the_indexer_writes_is_not_a_payload() {
		let short = super::super::filter::MIN_BYTES - 1;
		let mut bytes = vec![KIND_INDEXED];
		bytes.extend_from_slice(Uuid::from_u128(9).as_bytes());
		bytes.extend_from_slice(&(short as u32).to_le_bytes());
		bytes.extend(vec![1; short]);
		assert!(decode_payload(&bytes).is_none());
	}

	#[test]
	fn a_zero_filled_indexed_record_is_not_a_payload() {
		assert!(decode_payload(&[0u8; 21]).is_none());
	}

	#[test]
	fn a_frame_cut_short_is_reported_as_torn() {
		let mut bytes = header(true, &[0; 16], 0);
		bytes.extend(frame(0, b"complete"));
		bytes.extend(frame(1, b"cut"));
		bytes.truncate(bytes.len() - 2);
		let (frames, torn) = split_frames(&bytes);
		assert_eq!(frames.len(), 1);
		assert!(torn);
	}
}

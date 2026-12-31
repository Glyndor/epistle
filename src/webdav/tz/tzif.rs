//! Reading a TZif file (RFC 9636), the compiled form of the zone database.

use super::{Offsets, posix};

const HEADER: usize = 44;

/// The six counts of a header.
struct Counts {
	ut: usize,
	standard: usize,
	leap: usize,
	time: usize,
	types: usize,
	chars: usize,
}

impl Counts {
	fn read(data: &[u8]) -> Option<Self> {
		if data.get(..4)? != b"TZif" {
			return None;
		}
		let count = |at: usize| {
			let bytes: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
			usize::try_from(u32::from_be_bytes(bytes)).ok()
		};
		Some(Self {
			ut: count(20)?,
			standard: count(24)?,
			leap: count(28)?,
			time: count(32)?,
			types: count(36)?,
			chars: count(40)?,
		})
	}

	/// The length of the data block whose times are `width` bytes.
	fn length(&self, width: usize) -> Option<usize> {
		self.time
			.checked_mul(width + 1)?
			.checked_add(self.types.checked_mul(6)?)?
			.checked_add(self.leap.checked_mul(width + 4)?)?
			.checked_add(self.chars)?
			.checked_add(self.standard)?
			.checked_add(self.ut)
	}
}

fn instant(bytes: &[u8]) -> Option<i64> {
	match bytes.len() {
		8 => Some(i64::from_be_bytes(bytes.try_into().ok()?)),
		_ => Some(i64::from(i32::from_be_bytes(bytes.try_into().ok()?))),
	}
}

/// The offsets of a TZif file, or `None` when it is not one.
pub(super) fn parse(data: &[u8]) -> Option<Offsets> {
	let version = *data.get(4)?;
	let first = Counts::read(data)?;
	// From version 2 on, a second block with 64-bit times follows the first.
	let (body, counts, width) = if version >= b'2' {
		let second = data.get(HEADER.checked_add(first.length(4)?)?..)?;
		(second.get(HEADER..)?, Counts::read(second)?, 8)
	} else {
		(data.get(HEADER..)?, first, 4)
	};
	let length = counts.length(width)?;
	let block = body.get(..length)?;
	let (times, rest) = block.split_at(counts.time * width);
	let (indexes, rest) = rest.split_at(counts.time);
	let offsets = rest
		.get(..counts.types * 6)?
		.as_chunks::<6>()
		.0
		.iter()
		.map(|kind| i64::from(i32::from_be_bytes([kind[0], kind[1], kind[2], kind[3]])))
		.collect::<Vec<_>>();
	let transitions = times
		.chunks_exact(width)
		.zip(indexes)
		.map(|(time, &index)| Some((instant(time)?, *offsets.get(usize::from(index))?)))
		.collect::<Option<Vec<_>>>()?;
	// Only the 64-bit block is followed by the rule of the later years.
	let footer = body.get(length..).filter(|_| width == 8);
	let tail = footer
		.and_then(|footer| std::str::from_utf8(footer).ok())
		.and_then(|footer| posix::parse(footer.trim_matches('\n')));
	Some(Offsets {
		initial: *offsets.first()?,
		transitions,
		tail,
	})
}

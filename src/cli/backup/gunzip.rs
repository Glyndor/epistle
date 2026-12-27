//! Decompressing a backup archive as it is read, with a ceiling on how many
//! bytes the decompression may produce.
//!
//! A restore reads the archive as a stream and never holds the store in
//! memory, so a gzip bomb cannot exhaust memory. The ceiling still stops an
//! archive from producing more than it declares. An archive this version
//! writes records the size of its tar in its first header, and that size is
//! the ceiling: the backup measures what it writes, so the record is never
//! too small. The record is trusted only up to the bound the restore runs
//! with (`--max-size`, [`MAX_EXPANDED`] by default): an archive that records
//! more is refused, so an archive cannot choose a ceiling of its own. An
//! archive that records nothing (one written before the record existed) is
//! held to a hundred times its compressed size, never less than [`FLOOR`] and
//! never more than the bound, so a small archive of a nearly empty data
//! directory restores whatever its ratio.

use std::io::{self, Read};

/// How many times its compressed size an archive without a recorded size may expand.
pub(super) const MAX_RATIO: u64 = 100;

/// The ceiling for an archive without a recorded size, however small: 64 MiB.
/// A tiny archive may expand a thousand times, so a floor in the gigabytes
/// would let a megabyte of input produce that much output.
pub(super) const FLOOR: u64 = 64 << 20;

/// The bound a restore runs with when no `--max-size` is given: 1 TiB. The
/// recorded size of an archive is trusted up to the bound, and an archive that
/// records more is refused before anything is written.
pub(super) const MAX_EXPANDED: u64 = 1 << 40;

/// The most bytes the decompression of an archive of `compressed` bytes may
/// produce when the archive records no size of its own: a ratio of its size,
/// never below [`FLOOR`] and never above `bound`.
pub(super) fn expansion_limit(compressed: u64, bound: u64) -> u64 {
	compressed.saturating_mul(MAX_RATIO).max(FLOOR).min(bound)
}

/// A reader that fails once more than `limit` bytes have passed through it.
/// The limit can be changed while reading, once the archive has said what it
/// holds.
pub(super) struct Capped<R> {
	inner: R,
	consumed: u64,
	limit: u64,
}

impl<R: Read> Capped<R> {
	pub(super) fn new(inner: R, limit: u64) -> Self {
		Self {
			inner,
			consumed: 0,
			limit,
		}
	}

	pub(super) fn set_limit(&mut self, limit: u64) {
		self.limit = limit;
	}

	/// The reader under this one, once the stream has been read.
	pub(super) fn into_inner(self) -> R {
		self.inner
	}
}

impl<R: Read> Read for Capped<R> {
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		if buf.is_empty() {
			return Ok(0);
		}
		let room = self.limit.saturating_sub(self.consumed);
		if room == 0 {
			// Past the ceiling only an end of stream is allowed.
			let mut probe = [0u8; 1];
			return match self.inner.read(&mut probe)? {
				0 => Ok(0),
				_ => Err(over_limit(self.limit)),
			};
		}
		let max = buf.len().min(usize::try_from(room).unwrap_or(usize::MAX));
		let read = self.inner.read(&mut buf[..max])?;
		self.consumed += read as u64;
		Ok(read)
	}
}

fn over_limit(limit: u64) -> io::Error {
	io::Error::other(format!(
		"the archive expands past {limit} bytes, more than it records or allows, so it is damaged or not a backup made by epistle; nothing was restored"
	))
}

/// Gunzip `data`, failing once the output would pass `limit` bytes.
pub(super) fn gunzip_capped(data: &[u8], limit: u64) -> io::Result<Vec<u8>> {
	let mut out = Vec::new();
	Capped::new(flate2::read::GzDecoder::new(data), limit).read_to_end(&mut out)?;
	Ok(out)
}

/// Gunzip a backup archive that records no size, refusing one that expands
/// past [`expansion_limit`] under [`MAX_EXPANDED`].
#[cfg(test)]
pub(super) fn gunzip_archive(data: &[u8]) -> io::Result<Vec<u8>> {
	gunzip_capped(data, expansion_limit(data.len() as u64, MAX_EXPANDED))
}

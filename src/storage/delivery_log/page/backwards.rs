//! The lines of a file from the last one to the first, a block at a time.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use super::super::lines::Line;

/// How much of the file one read takes.
const BLOCK: u64 = 64 * 1024;

/// A file being read from a point towards its start.
pub(super) struct Backwards {
	file: File,
	/// The offset in the file of the first byte of `held`.
	start: u64,
	/// The bytes read and not yet given out.
	held: Vec<u8>,
}

impl Backwards {
	/// Read `file` from `end`, or from where it ends now when `end` is
	/// `None` or past it.
	pub(super) fn new(file: File, end: Option<u64>) -> std::io::Result<Self> {
		let length = file.metadata()?.len();
		Ok(Self {
			file,
			start: end.map_or(length, |end| end.min(length)),
			held: Vec::new(),
		})
	}

	/// The bytes at the start of the file that are still to be given out.
	pub(super) fn position(&self) -> u64 {
		self.start + self.held.len() as u64
	}

	/// Put the line before the last one given into `line`, without its line
	/// ending. A line longer than `cap` is read through without being kept.
	pub(super) fn previous(&mut self, line: &mut Vec<u8>, cap: usize) -> std::io::Result<Line> {
		line.clear();
		if self.held.is_empty() && !self.fill()? {
			return Ok(Line::End);
		}
		if self.held.last() == Some(&b'\n') {
			self.held.pop();
		}
		let mut too_long = false;
		loop {
			if let Some(at) = self.held.iter().rposition(|byte| *byte == b'\n') {
				too_long |= self.held.len() - at - 1 > cap;
				if !too_long {
					line.extend_from_slice(&self.held[at + 1..]);
				}
				self.held.truncate(at + 1);
				break;
			}
			too_long |= self.held.len() > cap;
			if too_long {
				self.held.clear();
			}
			if !self.fill()? {
				if !too_long {
					line.append(&mut self.held);
				}
				break;
			}
		}
		Ok(if too_long { Line::TooLong } else { Line::Read })
	}

	/// Put the block before `held` in front of it; `false` at the start of
	/// the file.
	fn fill(&mut self) -> std::io::Result<bool> {
		if self.start == 0 {
			return Ok(false);
		}
		let size = self.start.min(BLOCK);
		let from = self.start - size;
		let mut block = vec![0; size as usize];
		self.file.seek(SeekFrom::Start(from))?;
		self.file.read_exact(&mut block)?;
		block.append(&mut self.held);
		self.held = block;
		self.start = from;
		Ok(true)
	}
}

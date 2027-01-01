//! Reading a backup tar as a stream: one member at a time, its data read
//! through [`Reader`] as the caller needs it.

use std::io::{self, Read};

use super::{RECORDED_SIZE_KEY, checksum, octal};
use crate::cli::backup::gunzip::{Capped, MAX_EXPANDED};

/// The most bytes a metadata member (PAX or GNU long name) may hold.
const METADATA_LIMIT: u64 = 64 << 10;

/// A regular file of the archive: its name, permission bits and size.
#[derive(Debug)]
pub(in crate::cli::backup) struct Member {
	pub(in crate::cli::backup) name: String,
	pub(in crate::cli::backup) mode: u32,
	pub(in crate::cli::backup) size: u64,
}

/// Reads a tar from `source`, refusing it once more than `limit` bytes have
/// been read, unless the archive records a size of its own.
pub(in crate::cli::backup) struct Reader<R: Read> {
	source: Capped<R>,
	/// Data bytes of the current member not read yet.
	data_left: u64,
	/// Padding after the current member's data.
	padding: u64,
	/// Whether the next header is the first block of the archive.
	first: bool,
	long_name: Option<String>,
	pax_size: Option<u64>,
	ended: bool,
	/// The most bytes the archive may record as its own size.
	bound: u64,
	recorded: bool,
}

fn truncated_before_end() -> io::Error {
	io::Error::other("archive is truncated before its end marker")
}

fn truncated_inside_member() -> io::Error {
	io::Error::other("archive is truncated inside a member")
}

impl<R: Read> Reader<R> {
	pub(in crate::cli::backup) fn new(source: R, limit: u64) -> Self {
		Self {
			source: Capped::new(source, limit),
			data_left: 0,
			padding: 0,
			first: true,
			long_name: None,
			pax_size: None,
			ended: false,
			bound: MAX_EXPANDED,
			recorded: false,
		}
	}

	/// Refuse an archive that records a size past `bound`, instead of the
	/// default bound.
	pub(in crate::cli::backup) fn bounded(mut self, bound: u64) -> Self {
		self.bound = bound;
		self
	}

	/// Whether the archive read so far records its size.
	pub(in crate::cli::backup) fn records_size(&self) -> bool {
		self.recorded
	}

	/// The source the reader reads from, once the stream has been read.
	pub(in crate::cli::backup) fn into_source(self) -> R {
		self.source.into_inner()
	}

	/// The next regular file, or `None` at the end marker. The data of the
	/// previous member that was not read is skipped.
	pub(in crate::cli::backup) fn next_member(&mut self) -> io::Result<Option<Member>> {
		if self.ended {
			return Ok(None);
		}
		self.skip_member()?;
		loop {
			let mut block = [0u8; 512];
			self.source
				.read_exact(&mut block)
				.map_err(|error| match error.kind() {
					io::ErrorKind::UnexpectedEof => truncated_before_end(),
					_ => error,
				})?;
			let first = std::mem::replace(&mut self.first, false);
			if block.iter().all(|&byte| byte == 0) {
				self.ended = true;
				return Ok(None);
			}
			if &block[257..262] != b"ustar" {
				return Err(io::Error::other("archive member is not a ustar header"));
			}
			if octal(&block[148..156], "checksum")? != u64::from(checksum(&block)) {
				return Err(io::Error::other("archive header checksum does not match"));
			}
			let ustar_size = octal(&block[124..136], "size")?;
			match block[156] {
				b'0' | 0 => {
					let size = self.pax_size.take().unwrap_or(ustar_size);
					let name = match self.long_name.take() {
						Some(name) => name,
						None => header_name(&block),
					};
					let mode = octal(&block[100..108], "mode")? as u32;
					self.data_left = size;
					self.padding = padding(size);
					return Ok(Some(Member { name, mode, size }));
				}
				b'x' => {
					let records = self.metadata(ustar_size)?;
					if let Some(path) = pax_field(&records, "path")? {
						self.long_name = Some(path);
					}
					if let Some(size) = pax_field(&records, "size")? {
						self.pax_size =
							Some(size.parse().map_err(|_| {
								io::Error::other("archive has a malformed PAX size")
							})?);
					}
				}
				b'L' => {
					let data = self.metadata(ustar_size)?;
					let end = data
						.iter()
						.position(|&byte| byte == 0)
						.unwrap_or(data.len());
					self.long_name = Some(String::from_utf8_lossy(&data[..end]).into_owned());
				}
				b'g' => {
					let records = self.metadata(ustar_size)?;
					if first && let Some(size) = pax_field(&records, RECORDED_SIZE_KEY)? {
						let size: u64 = size
							.parse()
							.map_err(|_| io::Error::other("archive records a malformed size"))?;
						if size > self.bound {
							return Err(io::Error::other(format!(
								"the archive records a size of {size} bytes, past the {} bytes that --max-size allows; raise --max-size to restore it; nothing was restored",
								self.bound
							)));
						}
						self.source.set_limit(size);
						self.recorded = true;
					}
				}
				// A PAX or GNU name belongs to the member right after it, a
				// directory included: it must not carry over to the next file.
				b'5' => {
					self.metadata(ustar_size)?;
					self.long_name = None;
					self.pax_size = None;
				}
				kind => {
					return Err(io::Error::other(format!(
						"archive member of type '{}' is not a regular file",
						char::from(kind)
					)));
				}
			}
		}
	}

	/// The data of a metadata member, padding skipped after it.
	fn metadata(&mut self, size: u64) -> io::Result<Vec<u8>> {
		if size > METADATA_LIMIT {
			return Err(io::Error::other(
				"archive has a metadata member that is too large",
			));
		}
		let mut data = vec![0u8; size as usize];
		self.source
			.read_exact(&mut data)
			.map_err(|_| truncated_inside_member())?;
		self.discard(padding(size))?;
		Ok(data)
	}

	/// Read what is left of the stream after the end marker, so the gzip trailer
	/// is read too: the checksum and the length it records are compared there,
	/// and a damaged archive fails here.
	pub(in crate::cli::backup) fn drain(&mut self) -> io::Result<()> {
		let mut buf = [0u8; 8192];
		while self.source.read(&mut buf)? != 0 {}
		Ok(())
	}

	/// Read and drop the data and padding of the current member.
	fn skip_member(&mut self) -> io::Result<()> {
		let mut buf = [0u8; 8192];
		while self.data_left > 0 {
			if self.read(&mut buf)? == 0 {
				return Err(truncated_inside_member());
			}
		}
		let padding = std::mem::take(&mut self.padding);
		self.discard(padding)
	}

	fn discard(&mut self, mut count: u64) -> io::Result<()> {
		let mut buf = [0u8; 512];
		while count > 0 {
			let take = count.min(buf.len() as u64) as usize;
			self.source
				.read_exact(&mut buf[..take])
				.map_err(|_| truncated_inside_member())?;
			count -= take as u64;
		}
		Ok(())
	}
}

impl<R: Read> Read for Reader<R> {
	/// Reads the data of the current member, and nothing past it.
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		if self.data_left == 0 || buf.is_empty() {
			return Ok(0);
		}
		let max = buf
			.len()
			.min(usize::try_from(self.data_left).unwrap_or(usize::MAX));
		let read = self.source.read(&mut buf[..max])?;
		if read == 0 {
			return Err(truncated_inside_member());
		}
		self.data_left -= read as u64;
		Ok(read)
	}
}

/// Every regular file in `tar`, with the name a PAX `path` record or a GNU
/// long name gave it. Fails on a damaged header, a truncated member, or a
/// member that is not a file: the restore lays down files and nothing else.
pub(in crate::cli::backup) fn read_entries(tar: &[u8]) -> io::Result<Vec<super::Entry>> {
	let mut reader = Reader::new(tar, u64::MAX);
	let mut out = Vec::new();
	while let Some(member) = reader.next_member()? {
		let mut data = Vec::new();
		reader.read_to_end(&mut data)?;
		out.push((member.name, member.mode, data));
	}
	Ok(out)
}

fn padding(size: u64) -> u64 {
	(512 - size % 512) % 512
}

/// The name in a ustar header: `prefix/name` when the prefix field is set.
fn header_name(header: &[u8]) -> String {
	let field = |range: std::ops::Range<usize>| {
		let bytes = &header[range];
		let end = bytes
			.iter()
			.position(|&byte| byte == 0)
			.unwrap_or(bytes.len());
		String::from_utf8_lossy(&bytes[..end]).into_owned()
	};
	let (prefix, name) = (field(345..500), field(0..100));
	if prefix.is_empty() {
		name
	} else {
		format!("{prefix}/{name}")
	}
}

/// The last value of `key` in the PAX records of `records`, if it has one.
fn pax_field(mut records: &[u8], key: &str) -> io::Result<Option<String>> {
	let mut value = None;
	while !records.is_empty() {
		let malformed = || io::Error::other("archive has a malformed PAX record");
		let space = records
			.iter()
			.position(|&byte| byte == b' ')
			.ok_or_else(malformed)?;
		let length: usize = std::str::from_utf8(&records[..space])
			.ok()
			.and_then(|digits| digits.parse().ok())
			.ok_or_else(malformed)?;
		let record = records.get(space + 1..length).ok_or_else(malformed)?;
		let record = record.strip_suffix(b"\n").ok_or_else(malformed)?;
		if let Some(found) = record.strip_prefix(format!("{key}=").as_bytes()) {
			value = Some(String::from_utf8(found.to_vec()).map_err(|_| malformed())?);
		}
		records = &records[length..];
	}
	Ok(value)
}

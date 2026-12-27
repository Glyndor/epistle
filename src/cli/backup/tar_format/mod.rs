//! The tar layout of `epistle backup`, written and read here by hand.
//!
//! Every member is a regular ustar entry, as releases up to 0.11 wrote
//! them, so their archives still restore. A name over the 100 bytes a ustar
//! header holds gets a POSIX PAX extended header (`x`) in front carrying a
//! `path` record; the correspondent store alone names files
//! `correspondents/<64 hex>/<64 hex>`, and those releases refused to back
//! them up. A member of 8 GiB or more carries its size in a PAX `size`
//! record, because the ustar size field holds 11 octal digits. GNU tar and
//! Podman read PAX. Nothing here writes sparse or GNU entries, which Podman
//! refuses.
//!
//! The archive starts with a PAX global header (`g`) that records the size of
//! the tar in bytes. The restore never reads more than that, so the record is
//! the ceiling of the decompression. Tar readers that do not know the record
//! ignore it.

use std::io::{self, Read, Write};

use flate2::Compression;
use flate2::write::GzEncoder;

mod read;

pub(super) use read::{Reader, read_entries};

/// One archive member: name, permission bits, contents.
pub(super) type Entry = (String, u32, Vec<u8>);

/// The bytes a ustar header keeps for a name.
const NAME_FIELD: usize = 100;

/// The first size a ustar size field cannot hold: 8 GiB.
const SIZE_FIELD_LIMIT: u64 = 1 << 33;

/// The PAX key of the global header that records the size of the tar.
pub(super) const RECORDED_SIZE_KEY: &str = "epistle.tar-size";

/// Build a gzip-compressed archive from `entries`, with no recorded size.
pub(super) fn tar_gz(entries: &[Entry]) -> io::Result<Vec<u8>> {
	let mut writer = Writer::new(GzEncoder::new(Vec::new(), Compression::default()), None)?;
	for (name, mode, data) in entries {
		writer.member(name, *mode, data.len() as u64, &mut &data[..])?;
	}
	writer.finish()?.finish()
}

/// Writes members one at a time to `out`, so the archive never holds more than
/// the member being copied.
pub(super) struct Writer<W: Write> {
	out: W,
}

impl<W: Write> Writer<W> {
	/// Start an archive on `out`. With `recorded`, the global header records
	/// that many bytes as the size of the tar.
	pub(super) fn new(mut out: W, recorded: Option<u64>) -> io::Result<Self> {
		if let Some(size) = recorded {
			out.write_all(&global_header(size))?;
		}
		Ok(Self { out })
	}

	/// Write one regular file of exactly `size` bytes, read from `data`.
	pub(super) fn member<R: Read>(
		&mut self,
		name: &str,
		mode: u32,
		size: u64,
		data: &mut R,
	) -> io::Result<()> {
		self.out.write_all(&member_blocks(name, mode, size))?;
		let copied = io::copy(&mut data.take(size), &mut self.out)?;
		if copied != size {
			return Err(io::Error::other(
				"a file changed size while it was archived",
			));
		}
		self.out.write_all(&vec![0u8; padding(size)])
	}

	/// Write the end marker and hand back `out`.
	pub(super) fn finish(mut self) -> io::Result<W> {
		self.out.write_all(&[0u8; 1024])?;
		Ok(self.out)
	}
}

/// The bytes a member takes before its data: its PAX extended header when it
/// needs one, and its ustar header.
pub(super) fn member_blocks(name: &str, mode: u32, size: u64) -> Vec<u8> {
	let mut records = Vec::new();
	if name.len() > NAME_FIELD {
		records.extend(pax_record("path", name));
	}
	if size >= SIZE_FIELD_LIMIT {
		records.extend(pax_record("size", &size.to_string()));
	}
	let mut out = Vec::new();
	if !records.is_empty() {
		let label = format!("PaxHeaders/{name}");
		out.extend_from_slice(&header(label.as_bytes(), 0o644, records.len(), b'x'));
		out.extend_from_slice(&records);
		out.resize(out.len().div_ceil(512) * 512, 0);
	}
	// A size the field cannot hold is left at zero: the PAX record carries it.
	let field = if size < SIZE_FIELD_LIMIT { size } else { 0 };
	out.extend_from_slice(&header(name.as_bytes(), mode, field as usize, b'0'));
	out
}

/// The bytes one member takes in the tar, its headers, data and padding.
pub(super) fn member_len(name: &str, size: u64) -> u64 {
	member_blocks(name, 0, size).len() as u64 + size + padding(size) as u64
}

/// The global header that records `size` as the size of the tar.
fn global_header(size: u64) -> Vec<u8> {
	let record = pax_record(RECORDED_SIZE_KEY, &size.to_string());
	let mut out = header(b"pax_global_header", 0o644, record.len(), b'g').to_vec();
	out.extend_from_slice(&record);
	out.resize(out.len().div_ceil(512) * 512, 0);
	out
}

/// The size of a tar whose members take `members` bytes, end marker and
/// global header included. The global header holds the size, so the value is
/// found by repeating until it settles.
pub(super) fn recorded_size(members: u64) -> u64 {
	let mut recorded = members + 1024;
	loop {
		let next = members + 1024 + global_header(recorded).len() as u64;
		if next == recorded {
			return recorded;
		}
		recorded = next;
	}
}

/// The padding after `size` bytes of data, to the next 512-byte block.
fn padding(size: u64) -> usize {
	((512 - size % 512) % 512) as usize
}

/// One PAX record, `<length> <key>=<value>\n`, where the length counts the
/// whole record including its own digits.
fn pax_record(key: &str, value: &str) -> Vec<u8> {
	let body = format!(" {key}={value}\n");
	let mut length = body.len();
	while length != body.len() + length.to_string().len() {
		length = body.len() + length.to_string().len();
	}
	format!("{length}{body}").into_bytes()
}

/// A 512-byte ustar header. `name` is cut to the 100 bytes the field holds;
/// a longer name travels in a PAX record before it. `mode` is masked to the
/// permission, setuid, setgid and sticky bits.
pub(super) fn header(name: &[u8], mode: u32, size: usize, kind: u8) -> [u8; 512] {
	let mut header = [0u8; 512];
	let name = &name[..name.len().min(NAME_FIELD)];
	header[..name.len()].copy_from_slice(name);
	write_field(&mut header, 100, 8, &format!("{:07o}", mode & 0o7777));
	write_field(&mut header, 108, 8, "0000000"); // uid
	write_field(&mut header, 116, 8, "0000000"); // gid
	write_field(&mut header, 124, 12, &format!("{size:011o}"));
	write_field(&mut header, 136, 12, "00000000000"); // mtime
	header[156] = kind;
	header[257..263].copy_from_slice(b"ustar\0");
	header[263..265].copy_from_slice(b"00");
	// The checksum is the sum of the header with its own field as spaces,
	// computed last: a checksum over a field written after it is one tar
	// rejects.
	header[148..156].copy_from_slice(b"        ");
	let chksum = format!("{:06o}\0 ", checksum(&header));
	header[148..156].copy_from_slice(chksum.as_bytes());
	header
}

fn write_field(header: &mut [u8; 512], offset: usize, len: usize, value: &str) {
	let bytes = value.as_bytes();
	let n = bytes.len().min(len - 1);
	header[offset..offset + n].copy_from_slice(&bytes[..n]);
}

fn checksum(header: &[u8]) -> u32 {
	header
		.iter()
		.enumerate()
		.map(|(index, &byte)| {
			if (148..156).contains(&index) {
				32
			} else {
				u32::from(byte)
			}
		})
		.sum()
}

fn octal(field: &[u8], what: &str) -> io::Result<u64> {
	let text = String::from_utf8_lossy(field);
	let text = text.trim_matches(|c| c == '\0' || c == ' ');
	u64::from_str_radix(text, 8)
		.map_err(|_| io::Error::other(format!("archive header has a {what} that is not octal")))
}

#[cfg(test)]
mod tests;

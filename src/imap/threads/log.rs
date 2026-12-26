//! A file of lines that is appended to and now and then replaced whole. The
//! first line is `{magic} {generation} {note}`; the generation changes with
//! every replacement, which is how a reader that keeps the file in memory
//! knows to read it again. A line without its newline is an interrupted
//! append and is dropped.
//!
//! Every method is called with the thread lock of the account held.

use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};

use uuid::Uuid;

use crate::util::fs_walk::rooted_write;
use crate::util::path_component::AccountRoot;

pub(super) struct Log {
	name: &'static str,
	magic: &'static str,
	generation: String,
	/// Bytes already taken in.
	offset: u64,
	/// Whether a file whose header is damaged is read as absent, so it is
	/// replaced and rebuilt from the messages, as a damaged line is.
	absent_when_damaged: bool,
}

impl Log {
	pub(super) fn new(name: &'static str, magic: &'static str) -> Self {
		Self {
			name,
			magic,
			generation: String::new(),
			offset: 0,
			absent_when_damaged: false,
		}
	}

	/// The same log, read as absent when its header is damaged.
	pub(super) fn absent_when_damaged(mut self) -> Self {
		self.absent_when_damaged = true;
		self
	}

	/// Whether the file on disk is the one this value has been reading.
	pub(super) fn current(&self, root: &AccountRoot) -> io::Result<bool> {
		match self.open(root)? {
			Some((_, generation, _, _, length)) => {
				Ok(generation == self.generation && self.offset <= length)
			}
			None => Ok(false),
		}
	}

	/// The generation of the file being read.
	pub(super) fn generation(&self) -> &str {
		&self.generation
	}

	/// The lines beyond those already taken in, each with the place it starts
	/// at, and the note of the header. A missing file is created.
	#[allow(clippy::type_complexity)]
	pub(super) fn read_new(
		&mut self,
		root: &AccountRoot,
	) -> io::Result<(Vec<(u64, String)>, usize)> {
		let Some((mut reader, generation, note, header, _)) = self.open(root)? else {
			self.replace(root, "", 0)?;
			return Ok((Vec::new(), 0));
		};
		if generation != self.generation {
			self.generation = generation;
			self.offset = header;
		}
		reader.seek(SeekFrom::Start(self.offset))?;
		let mut added = Vec::new();
		reader.read_to_end(&mut added)?;
		let complete = added
			.iter()
			.rposition(|&byte| byte == b'\n')
			.map_or(0, |end| end + 1);
		let from = self.offset;
		self.offset += complete as u64;
		if complete < added.len() {
			rooted_write::open_append(root.data_dir(), &root.file(self.name)?)?
				.set_len(self.offset)?;
		}
		Ok((placed(&added[..complete], from), note))
	}

	/// Every line taken in, each with the place it starts at.
	pub(super) fn read_all(&self, root: &AccountRoot) -> io::Result<Vec<(u64, String)>> {
		let Some((mut reader, _, _, header, _)) = self.open(root)? else {
			return Ok(Vec::new());
		};
		reader.seek(SeekFrom::Start(header))?;
		let mut text = Vec::new();
		reader
			.take(self.offset.saturating_sub(header))
			.read_to_end(&mut text)?;
		Ok(placed(&text, header))
	}

	/// The line that starts at `place`, without its newline.
	pub(super) fn line_at(&self, root: &AccountRoot, place: u64) -> io::Result<String> {
		let mut file = rooted_write::open_read(root.data_dir(), &root.file(self.name)?)?;
		file.seek(SeekFrom::Start(place))?;
		let mut line = String::new();
		BufReader::new(file).read_line(&mut line)?;
		let length = line.trim_end_matches('\n').len();
		line.truncate(length);
		Ok(line)
	}

	/// Append whole lines, on disk when `sync` asks for it, and say where the
	/// first of them starts. A write that fails is taken back.
	pub(super) fn append(&mut self, root: &AccountRoot, text: &str, sync: bool) -> io::Result<u64> {
		let place = self.offset;
		let mut file = rooted_write::open_append(root.data_dir(), &root.file(self.name)?)?;
		let written = file
			.write_all(text.as_bytes())
			.and_then(|()| if sync { file.sync_data() } else { Ok(()) });
		if written.is_err() {
			let _ = file.set_len(self.offset);
		} else {
			self.offset += text.len() as u64;
		}
		written.map(|()| place)
	}

	/// Replace the file with `body` under a new generation, durably, and say
	/// where the body starts.
	pub(super) fn replace(
		&mut self,
		root: &AccountRoot,
		body: &str,
		note: usize,
	) -> io::Result<u64> {
		let generation = Uuid::now_v7().simple().to_string();
		let text = format!("{} {generation} {note}\n{body}", self.magic);
		let staging = root.file(&format!("{}.{generation}.tmp", self.name))?;
		let moved = std::fs::File::create(&staging)
			.and_then(|mut file| {
				file.write_all(text.as_bytes())?;
				file.sync_all()
			})
			.and_then(|()| std::fs::rename(&staging, root.file(self.name)?));
		if moved.is_err() {
			let _ = std::fs::remove_file(&staging);
		}
		moved?;
		// The new name survives a power cut once the directory is synced.
		#[cfg(unix)]
		std::fs::File::open(root.as_path())?.sync_all()?;
		self.generation = generation;
		self.offset = text.len() as u64;
		Ok((text.len() - body.len()) as u64)
	}

	/// The open file with its generation, note, header length and length.
	#[allow(clippy::type_complexity)]
	fn open(
		&self,
		root: &AccountRoot,
	) -> io::Result<Option<(BufReader<std::fs::File>, String, usize, u64, u64)>> {
		let file = match rooted_write::open_read(root.data_dir(), &root.file(self.name)?) {
			Ok(file) => file,
			Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
			Err(error) => return Err(error),
		};
		let length = file.metadata()?.len();
		let mut reader = BufReader::new(file);
		let mut header = String::new();
		reader.read_line(&mut header)?;
		let parsed = header
			.strip_prefix(self.magic)
			.filter(|_| header.ends_with('\n'))
			.and_then(|rest| {
				let mut fields = rest.split_whitespace();
				let (Some(generation), Some(note)) = (fields.next(), fields.next()) else {
					return None;
				};
				let note: usize = note.parse().ok()?;
				Some((generation.to_string(), note))
			});
		let Some((generation, note)) = parsed else {
			if self.absent_when_damaged {
				return Ok(None);
			}
			return Err(io::Error::other(format!("unknown file {}", self.name)));
		};
		Ok(Some((
			reader,
			generation,
			note,
			header.len() as u64,
			length,
		)))
	}
}

/// The lines of `bytes`, which ends at a newline and starts at `from` in the
/// file, each with the place it starts at.
fn placed(bytes: &[u8], from: u64) -> Vec<(u64, String)> {
	let mut place = from;
	bytes
		.split_inclusive(|&byte| byte == b'\n')
		.map(|line| {
			let start = place;
			place += line.len() as u64;
			let text = String::from_utf8_lossy(line);
			(start, text.trim_end_matches(['\r', '\n']).to_string())
		})
		.collect()
}

//! The chunks of an encrypted archive, written and read as a stream.

use std::io::{self, Chain, Cursor, Read, Write};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use zeroize::Zeroizing;

use super::keys::{FINGERPRINT_LEN, Identity, Recipient, WRAPPED_LEN, random_key};

/// The first bytes of an encrypted archive: [`SEALED`] and the digit of the
/// format version. A plain one starts with the gzip magic, so the two cannot
/// be confused.
pub(super) const MAGIC: &[u8; 8] = b"EPSTLBK1";

/// What the magic of every format version starts with.
const SEALED: &[u8] = b"EPSTLBK";

/// The plaintext bytes of every chunk but the last.
pub(super) const CHUNK: usize = 1 << 20;

/// The bytes sealing adds to a chunk.
pub(super) const TAG_LEN: usize = 16;

fn chunk_key(key: &[u8]) -> io::Result<LessSafeKey> {
	UnboundKey::new(&AES_256_GCM, key)
		.map(LessSafeKey::new)
		.map_err(|_| io::Error::other("the archive key is unusable"))
}

/// The number of a chunk and the mark of the last one, as its nonce and its
/// associated data. The key is random for each archive, so no nonce repeats.
fn position(counter: u64, last: bool) -> [u8; NONCE_LEN] {
	let mut position = [0u8; NONCE_LEN];
	position[NONCE_LEN - 9..NONCE_LEN - 1].copy_from_slice(&counter.to_be_bytes());
	position[NONCE_LEN - 1] = u8::from(last);
	position
}

/// Seals what is written to it for a recipient. [`SealWriter::finish`] writes
/// the last chunk; an archive without it is refused.
pub(in crate::cli::backup) struct SealWriter<W: Write> {
	out: W,
	key: LessSafeKey,
	buffer: Zeroizing<Vec<u8>>,
	counter: u64,
}

impl<W: Write> SealWriter<W> {
	/// Write the header to `out`, with a new archive key wrapped for
	/// `recipient`.
	pub(in crate::cli::backup) fn new(mut out: W, recipient: &Recipient) -> io::Result<Self> {
		let key = random_key()?;
		out.write_all(MAGIC)?;
		out.write_all(&recipient.fingerprint())?;
		out.write_all(&recipient.wrap(&key)?)?;
		Ok(Self {
			out,
			key: chunk_key(&key)?,
			// The whole chunk and its tag, so the plaintext is never moved to
			// a larger allocation and left behind.
			buffer: Zeroizing::new(Vec::with_capacity(CHUNK + TAG_LEN)),
			counter: 0,
		})
	}

	fn seal(&mut self, last: bool) -> io::Result<()> {
		let position = position(self.counter, last);
		let buffer: &mut Vec<u8> = &mut self.buffer;
		self.key
			.seal_in_place_append_tag(
				Nonce::assume_unique_for_key(position),
				Aad::from(position),
				buffer,
			)
			.map_err(|_| io::Error::other("sealing the archive failed"))?;
		self.out.write_all(&self.buffer)?;
		self.buffer.clear();
		self.counter += 1;
		Ok(())
	}

	/// Seal what is left as the last chunk and hand back `out`.
	pub(in crate::cli::backup) fn finish(mut self) -> io::Result<W> {
		self.seal(true)?;
		self.out.flush()?;
		Ok(self.out)
	}
}

impl<W: Write> Write for SealWriter<W> {
	fn write(&mut self, data: &[u8]) -> io::Result<usize> {
		if data.is_empty() {
			return Ok(0);
		}
		// A full chunk is sealed only once more data follows it, so it is
		// known not to be the last one.
		if self.buffer.len() == CHUNK {
			self.seal(false)?;
		}
		let take = data.len().min(CHUNK - self.buffer.len());
		self.buffer.extend_from_slice(&data[..take]);
		Ok(take)
	}

	/// Flushes what is sealed; the chunk being filled stays until it is full
	/// or the archive is finished.
	fn flush(&mut self) -> io::Result<()> {
		self.out.flush()
	}
}

/// Reads the plaintext of the chunks. Nothing of a chunk is handed out before
/// the whole chunk has been authenticated.
pub(in crate::cli) struct Opener<R: Read> {
	source: R,
	key: LessSafeKey,
	buffer: Zeroizing<Vec<u8>>,
	/// The first byte of the next chunk, read to learn that there is one.
	carry: Option<u8>,
	counter: u64,
	/// The plaintext of `buffer` still to hand out: `start..end`.
	start: usize,
	end: usize,
	done: bool,
}

impl<R: Read> Opener<R> {
	fn next_chunk(&mut self) -> io::Result<()> {
		let want = CHUNK + TAG_LEN + 1;
		self.buffer.clear();
		if let Some(byte) = self.carry.take() {
			self.buffer.push(byte);
		}
		let missing = (want - self.buffer.len()) as u64;
		self.source
			.by_ref()
			.take(missing)
			.read_to_end(&mut self.buffer)?;
		let last = self.buffer.len() < want;
		if !last {
			self.carry = self.buffer.pop();
		}
		let position = position(self.counter, last);
		let plain = self
			.key
			.open_in_place(
				Nonce::assume_unique_for_key(position),
				Aad::from(position),
				&mut self.buffer,
			)
			.map_err(|_| {
				io::Error::other(format!(
					"chunk {} of the encrypted archive does not authenticate: the archive is changed, reordered or cut short",
					self.counter
				))
			})?
			.len();
		self.start = 0;
		self.end = plain;
		self.counter += 1;
		self.done = last;
		Ok(())
	}
}

impl<R: Read> Read for Opener<R> {
	fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
		if out.is_empty() {
			return Ok(0);
		}
		while self.start == self.end {
			if self.done {
				return Ok(0);
			}
			self.next_chunk()?;
		}
		let take = out.len().min(self.end - self.start);
		out[..take].copy_from_slice(&self.buffer[self.start..self.start + take]);
		self.start += take;
		Ok(take)
	}
}

/// An archive as the restore reads it: the compressed tar, whether it came
/// sealed or not.
pub(in crate::cli) enum Opened<R: Read> {
	/// Not encrypted: passed through, the bytes read to tell included.
	Plain(Chain<Cursor<Vec<u8>>, R>),
	/// Encrypted: each chunk is authenticated as it is read.
	Sealed(Box<Opener<R>>),
}

impl<R: Read> Read for Opened<R> {
	fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
		match self {
			Opened::Plain(source) => source.read(out),
			Opened::Sealed(opener) => opener.read(out),
		}
	}
}

/// Read the header of `source` and refuse it as [`open`] would, then return the
/// archive whole, header included. A restore calls it before it looks at the
/// disk, and opens the archive later, each time it reads it.
pub(in crate::cli) fn check_header<R: Read>(
	mut source: R,
	identity: Option<&Identity>,
) -> io::Result<Chain<Cursor<Vec<u8>>, R>> {
	let mut head = Vec::new();
	source
		.by_ref()
		.take((MAGIC.len() + FINGERPRINT_LEN + WRAPPED_LEN) as u64)
		.read_to_end(&mut head)?;
	open(&head[..], identity)?;
	Ok(Cursor::new(head).chain(source))
}

/// Look at the first bytes of `source` and open it. An encrypted archive needs
/// `identity`; without one it is refused.
pub(in crate::cli) fn open<R: Read>(
	mut source: R,
	identity: Option<&Identity>,
) -> io::Result<Opened<R>> {
	let mut head = Vec::new();
	source
		.by_ref()
		.take(MAGIC.len() as u64)
		.read_to_end(&mut head)?;
	if head != MAGIC {
		if let Some(&[version]) = head.strip_prefix(SEALED)
			&& version > MAGIC[SEALED.len()]
		{
			return Err(io::Error::other(format!(
				"this archive was sealed by a newer epistle (format {}); restore it with that version or later",
				version - b'0'
			)));
		}
		return Ok(Opened::Plain(Cursor::new(head).chain(source)));
	}
	let Some(identity) = identity else {
		return Err(io::Error::other(
			"the archive is encrypted: pass --identity <FILE> with the identity of the recipient it was made for",
		));
	};
	let mut header = vec![0u8; FINGERPRINT_LEN + WRAPPED_LEN];
	source.read_exact(&mut header).map_err(|error| {
		if error.kind() == io::ErrorKind::UnexpectedEof {
			io::Error::other("the encrypted archive is cut short inside its header")
		} else {
			error
		}
	})?;
	let (fingerprint, wrapped) = header.split_at(FINGERPRINT_LEN);
	identity.check_fingerprint(fingerprint)?;
	let key = identity.unwrap_key(wrapped)?;
	Ok(Opened::Sealed(Box::new(Opener {
		source,
		key: chunk_key(&key)?,
		buffer: Zeroizing::new(Vec::with_capacity(CHUNK + TAG_LEN + 1)),
		carry: None,
		counter: 0,
		start: 0,
		end: 0,
		done: false,
	})))
}

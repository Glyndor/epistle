//! The body of a `GET`, read from the open file as the client takes it.
//!
//! The file is not read whole before the first octet goes out: each frame
//! is read when the connection is ready for it, into one buffer kept for the
//! whole body, of at most [`CHUNK`] octets. The write bounds of the listener
//! (see `net::http_serve`) end a connection whose client stops taking them.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use futures_core::Stream;
use hyper::body::Bytes;
use tokio::fs::File;
use tokio::io::{AsyncRead, ReadBuf};

/// Largest frame read from the file at once, in octets.
pub const CHUNK: usize = 64 * 1024;

/// The first `length` octets of an open file, in frames of at most [`CHUNK`].
/// A file that ends early ends the body early, so the connection is closed
/// instead of a shorter body being taken for the whole file.
pub struct FileChunks {
	file: File,
	remaining: u64,
	/// Read into for every frame, so a poll that waits does not allocate.
	buf: Vec<u8>,
}

impl FileChunks {
	/// Read `length` octets of `file`, the length its headers declared.
	pub fn new(file: File, length: u64) -> Self {
		let size = usize::try_from(length).map_or(CHUNK, |left| left.min(CHUNK));
		FileChunks {
			file,
			remaining: length,
			buf: vec![0u8; size],
		}
	}
}

impl Stream for FileChunks {
	type Item = io::Result<Bytes>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		let this = &mut *self;
		if this.remaining == 0 {
			return Poll::Ready(None);
		}
		let want = usize::try_from(this.remaining).map_or(CHUNK, |left| left.min(CHUNK));
		let mut read = ReadBuf::new(&mut this.buf[..want]);
		match Pin::new(&mut this.file).poll_read(cx, &mut read) {
			Poll::Pending => Poll::Pending,
			Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
			Poll::Ready(Ok(())) => {
				let filled = read.filled().len();
				if filled == 0 {
					this.remaining = 0;
					return Poll::Ready(None);
				}
				this.remaining -= filled as u64;
				Poll::Ready(Some(Ok(Bytes::copy_from_slice(&this.buf[..filled]))))
			}
		}
	}
}

/// The reply body of a `GET`: the first `length` octets of `file`.
pub fn body(file: File, length: u64) -> Body {
	Body::from_stream(FileChunks::new(file, length))
}

#[cfg(test)]
mod tests;

//! What one message puts into the index. Every bound here ends in a record
//! that makes each search read the message, and the decoded text of a message
//! lives only while its filter is built.

use ring::hmac;
use uuid::Uuid;

use super::frame::Payload;
use super::{MAX_INDEXED_BYTES, filter, fold_within, trigrams};

/// The record of a message whose searchable text is `text`. Text past
/// [`MAX_INDEXED_BYTES`], before or after folding, gets no filter.
pub(super) fn payload_for(id: Uuid, text: &str, key: &hmac::Key) -> Payload {
	if text.len() > MAX_INDEXED_BYTES {
		return Payload::Always { id };
	}
	// NFKD can make a text many times longer than it was.
	let Some(folded) = fold_within(text, MAX_INDEXED_BYTES) else {
		return Payload::Always { id };
	};
	match filter::build(trigrams(&folded), key) {
		Some(filter) => Payload::Indexed { id, filter },
		None => Payload::Always { id },
	}
}

/// The decoded text of one message.
pub(super) struct Decoded(String);

impl Decoded {
	pub(super) fn new(text: String) -> Self {
		#[cfg(test)]
		counts::decoded();
		Self(text)
	}
}

impl std::ops::Deref for Decoded {
	type Target = str;

	fn deref(&self) -> &str {
		&self.0
	}
}

#[cfg(test)]
impl Drop for Decoded {
	fn drop(&mut self) {
		counts::dropped();
	}
}

/// How many decoded texts this thread made, and how many it held at once.
#[cfg(test)]
pub(super) mod counts {
	use std::cell::Cell;

	thread_local! {
		static ALIVE: Cell<usize> = const { Cell::new(0) };
		pub(in crate::search) static PEAK: Cell<usize> = const { Cell::new(0) };
		pub(in crate::search) static MADE: Cell<usize> = const { Cell::new(0) };
	}

	pub(super) fn decoded() {
		ALIVE.set(ALIVE.get() + 1);
		PEAK.set(PEAK.get().max(ALIVE.get()));
		MADE.set(MADE.get() + 1);
	}

	pub(super) fn dropped() {
		ALIVE.set(ALIVE.get().saturating_sub(1));
	}
}

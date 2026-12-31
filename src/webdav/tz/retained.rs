//! How many bytes of zone definitions the resolvers of this thread hold, so a
//! test can bound what a request keeps.

use std::cell::Cell;

thread_local! {
	static NOW: Cell<usize> = const { Cell::new(0) };
	static MOST: Cell<usize> = const { Cell::new(0) };
}

/// The share of one resolver, given back when it is dropped.
#[derive(Debug, Default)]
pub(super) struct Held(usize);

impl Held {
	pub(super) fn add(&mut self, bytes: usize) {
		self.0 += bytes;
		NOW.set(NOW.get() + bytes);
		MOST.set(MOST.get().max(NOW.get()));
	}
}

impl Drop for Held {
	fn drop(&mut self) {
		NOW.set(NOW.get() - self.0);
	}
}

/// The most bytes held at once on this thread.
pub(in crate::webdav) fn most() -> usize {
	MOST.get()
}

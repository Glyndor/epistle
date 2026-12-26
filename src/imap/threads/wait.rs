//! The budget one call of the threads may spend: its wait for the thread lock
//! and the messages it may read to give them a thread.

use std::cell::Cell;
use std::fs::{File, TryLockError};
use std::io;
use std::time::{Duration, Instant};

use super::upgrade;

/// How long one call waits for the thread lock, all its takings together.
#[cfg(not(test))]
const LOCK_WAIT: Duration = Duration::from_secs(5);
#[cfg(test)]
const LOCK_WAIT: Duration = Duration::from_millis(1500);
/// The same for a delivery or an append, whose thread may be saved later.
const BRIEF_WAIT: Duration = Duration::from_millis(250);
const LOCK_POLL: Duration = Duration::from_millis(20);

/// What one call may still spend: the wait for the thread lock, and the stored
/// messages it may read to give them a thread. A call that found the lock busy
/// does not wait for it again.
pub(crate) struct Wait {
	time: Cell<Duration>,
	messages: Cell<usize>,
}

impl Default for Wait {
	fn default() -> Self {
		Self::of(LOCK_WAIT)
	}
}

impl Wait {
	fn of(time: Duration) -> Self {
		Self {
			time: Cell::new(time),
			messages: Cell::new(upgrade::PASS),
		}
	}

	/// The wait of a call that can leave the thread for later.
	pub(super) fn brief() -> Self {
		Self::of(BRIEF_WAIT)
	}

	/// How many stored messages this call may still give a thread.
	pub(super) fn messages(&self) -> usize {
		self.messages.get()
	}

	pub(super) fn spend(&self, messages: usize) {
		self.messages
			.set(self.messages.get().saturating_sub(messages));
	}

	/// Take the lock of `file` within what is left of the wait.
	pub(super) fn lock(&self, file: &File) -> io::Result<()> {
		let start = Instant::now();
		let budget = self.time.get();
		loop {
			match file.try_lock() {
				Ok(()) => {
					self.time.set(budget.saturating_sub(start.elapsed()));
					return Ok(());
				}
				Err(TryLockError::WouldBlock) => {
					#[cfg(test)]
					super::store::busy::LAST.set(Some(budget));
					if start.elapsed() < budget {
						std::thread::sleep(LOCK_POLL);
						continue;
					}
					self.time.set(Duration::ZERO);
					return Err(io::Error::new(
						io::ErrorKind::WouldBlock,
						"the threads of the account are busy",
					));
				}
				Err(TryLockError::Error(error)) => return Err(error),
			}
		}
	}
}

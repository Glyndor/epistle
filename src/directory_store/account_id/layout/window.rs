//! The time one start gives to the folders that wait for a delivery.

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::smtp::quota::admission_wait::hold_admission_within;

/// How long the locks of a pass are waited for: one deadline for the whole of
/// it, however many accounts it holds, or one wait for each. What is left is
/// counted, and logged when the window is dropped.
pub(super) struct Window {
	/// None where each lock has `wait` to itself.
	deadline: Option<Instant>,
	wait: Duration,
	left: usize,
}

impl Window {
	pub(super) fn new(wait: Duration) -> Self {
		Self {
			deadline: Some(Instant::now() + wait),
			wait,
			left: 0,
		}
	}

	/// A window with no deadline for the pass, for a command its operator
	/// waits for: only the wait for each lock is bounded.
	pub(super) fn each(wait: Duration) -> Self {
		Self {
			deadline: None,
			wait,
			left: 0,
		}
	}

	/// Whether the deadline of the pass is behind.
	pub(super) fn expired(&self) -> bool {
		self.deadline.is_some_and(|at| Instant::now() >= at)
	}

	/// The admission lock of one account, or nothing once the deadline of the
	/// pass passed or when the lock is still taken at the end of its wait.
	pub(super) fn hold<'a>(&mut self, lock: &'a Mutex<()>) -> Option<MutexGuard<'a, ()>> {
		let left = self
			.deadline
			.map_or(self.wait, |at| at.saturating_duration_since(Instant::now()));
		let held = (!left.is_zero())
			.then(|| hold_admission_within(lock, left).ok())
			.flatten();
		if held.is_none() {
			self.left += 1;
		}
		held
	}
}

impl Drop for Window {
	fn drop(&mut self) {
		if self.left > 0 {
			tracing::warn!(
				left = self.left,
				"account folders were not moved or linked in the time this start gives the pass; each keeps its folder as it is, and the next start goes on"
			);
		}
	}
}

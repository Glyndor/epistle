//! The bounds on an answer the client does not take.
//!
//! A write that the peer does not accept for [`WRITE_STALL`] is cut, so a
//! client that stopped reading cannot hold its connection, its admission
//! place and the answer it was given. Once an answer has sent
//! [`RATE_FLOOR_AFTER`] octets, the peer also has to keep up with
//! [`MIN_RESPONSE_RATE`] over each [`RATE_WINDOW`] of waiting, so a client
//! that takes one octet at a time cannot hold the connection either.
//!
//! A window counts only the time in which a write waits, so time in which the
//! server sends nothing does not count against the client. A window opens at
//! the first write that waits in it and holds the octets accepted from then
//! on; it is judged when its waiting time reaches [`RATE_WINDOW`], and the
//! next one opens at once. The octets are counted per answer:
//! [`Pacer::begin_answer`] starts the count again for the next answer of a
//! keep-alive connection.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

use super::{MIN_RESPONSE_RATE, RATE_FLOOR_AFTER, RATE_WINDOW, WRITE_STALL};

/// Octets a window has to hold when it is judged, once the answer is past
/// [`RATE_FLOOR_AFTER`].
const MIN_WINDOW_OCTETS: u64 = MIN_RESPONSE_RATE * RATE_WINDOW.as_secs();

/// The bookkeeping of the output of one answer.
#[derive(Debug, Default)]
pub struct Pace {
	/// Octets the peer has accepted for this answer.
	written: u64,
	/// When the write that now waits began to wait.
	blocked_since: Option<Instant>,
	/// The rate window, open from the first write that waits in it.
	window: Option<Window>,
}

/// The octets accepted and the time spent waiting in one rate window.
#[derive(Debug, Default)]
struct Window {
	/// Octets the peer has accepted in the window.
	bytes: u64,
	/// Time spent waiting in the window, not counting the wait under way.
	waited: Duration,
	/// When the wait under way began to count toward the window.
	counting_since: Option<Instant>,
}

impl Window {
	/// The wait under way ends at `now`: the time it has run counts.
	fn end_wait(&mut self, now: Instant) {
		if let Some(counted_from) = self.counting_since.take() {
			self.waited = self
				.waited
				.saturating_add(now.saturating_duration_since(counted_from));
		}
	}
}

impl Pace {
	/// `bytes` octets were accepted at `now`. An accepted write ends its wait.
	pub fn accepted(&mut self, bytes: u64, now: Instant) {
		self.blocked_since = None;
		self.written = self.written.saturating_add(bytes);
		if let Some(window) = self.window.as_mut() {
			window.end_wait(now);
			window.bytes = window.bytes.saturating_add(bytes);
		}
	}

	/// A write waits at `now`. Returns the instant by which it has to be
	/// looked at again, or the error that cuts the connection.
	pub fn blocked(&mut self, now: Instant) -> io::Result<Instant> {
		let since = *self.blocked_since.get_or_insert(now);
		let stall_due = since + WRITE_STALL;
		if now >= stall_due {
			return Err(io::Error::new(
				io::ErrorKind::TimedOut,
				"the peer stopped reading the response",
			));
		}
		let window = self.window.get_or_insert_with(Window::default);
		let mut counted_from = *window.counting_since.get_or_insert(since);
		let waited = window
			.waited
			.saturating_add(now.saturating_duration_since(counted_from));
		if waited >= RATE_WINDOW {
			if self.written >= RATE_FLOOR_AFTER && window.bytes < MIN_WINDOW_OCTETS {
				return Err(io::Error::new(
					io::ErrorKind::TimedOut,
					"the peer reads the response below the minimum rate",
				));
			}
			*window = Window {
				counting_since: Some(now),
				..Window::default()
			};
			counted_from = now;
		}
		let window_due = counted_from + RATE_WINDOW.saturating_sub(window.waited);
		Ok(stall_due.min(window_due))
	}
}

/// A [`Pace`] with the timer that wakes a waiting write at its next check.
#[derive(Default)]
pub struct Pacer {
	pace: Pace,
	timer: Option<Pin<Box<Sleep>>>,
}

impl Pacer {
	/// A new answer starts on the connection: its octets are counted from
	/// zero, so its first [`RATE_FLOOR_AFTER`] octets are free of the rate.
	pub fn begin_answer(&mut self) {
		self.pace = Pace::default();
	}

	/// Judge one poll of a write, flush or shutdown. `polled` is what the
	/// stream answered; a flush that finished counts as zero octets.
	pub fn judge(
		&mut self,
		cx: &mut Context<'_>,
		polled: Poll<io::Result<usize>>,
	) -> Poll<io::Result<usize>> {
		let now = Instant::now();
		match polled {
			Poll::Ready(Ok(bytes)) => {
				self.pace.accepted(bytes as u64, now);
				Poll::Ready(Ok(bytes))
			}
			Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
			Poll::Pending => match self.pace.blocked(now) {
				Ok(due) => {
					let timer = self
						.timer
						.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
					timer.as_mut().reset(due);
					if timer.as_mut().poll(cx).is_ready() {
						// The timer fired between the check and now: look again.
						cx.waker().wake_by_ref();
					}
					Poll::Pending
				}
				Err(error) => Poll::Ready(Err(error)),
			},
		}
	}
}

#[cfg(test)]
mod tests;

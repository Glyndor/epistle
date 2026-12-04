//! The notifications in flight: a bounded ring the sampler appends to and
//! every stream reads from, and the count of open streams.
//!
//! A stream keeps only a position in the ring, never a queue of its own, so a
//! reader that does not keep up costs nothing: when the ring has moved past
//! its position it is dropped, and it resumes with `Last-Event-ID`.
//!
//! Every notification carries a UUID v7 minted when it is published; that is
//! the `id` a stream sends. The sequence number is only the notification's
//! place in this hub's ring. An id names a place only in the ring that minted
//! it, so one a different hub (another process, another start) sent is
//! unknown here and never resumes anything.

use std::collections::VecDeque;
use std::sync::Mutex;

use uuid::Uuid;

use super::limits::EventLimits;
use super::topic::{Reach, Topic};
use crate::api::Principal;
use crate::api::state::ApiState;

/// One notification: what changed and whom it concerns. No data.
#[derive(Debug, Clone)]
pub(super) struct Entry {
	pub seq: u64,
	/// The id the notification is sent under.
	pub id: Uuid,
	pub topic: Topic,
	pub reach: Reach,
}

/// What a stream finds in the ring past its position.
pub(super) enum Window {
	/// The ring moved past the position: the reader is too slow.
	Lagged,
	/// The notifications past the position that concern the reader, oldest first.
	Entries(Vec<(u64, Uuid, Topic)>),
}

struct Shared {
	ring: VecDeque<Entry>,
	/// The sequence number the next entry gets.
	next: u64,
	/// An id that stands for the ring's start, and the position after it: what
	/// a stream that has to refetch everything is given when no notification
	/// is held to name instead. Replaced whenever the ring is emptied, so an id
	/// from before is unknown.
	marker: (Uuid, u64),
	/// Streams open now.
	open: usize,
	/// Whether the sampler task is running.
	sampling: bool,
}

/// The ring, the stream count and the limits, one per server.
pub struct Hub {
	limits: EventLimits,
	shared: Mutex<Shared>,
}

impl Hub {
	pub(crate) fn new(limits: EventLimits) -> Self {
		Self {
			limits,
			shared: Mutex::new(Shared {
				ring: VecDeque::new(),
				next: 1,
				marker: (Uuid::now_v7(), 1),
				open: 0,
				sampling: false,
			}),
		}
	}

	pub(super) fn limits(&self) -> &EventLimits {
		&self.limits
	}

	fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
		self.shared.lock().unwrap_or_else(|p| p.into_inner())
	}

	/// Count one more open stream, or `false` when the server holds all it may.
	pub(super) fn admit(&self) -> bool {
		let mut shared = self.lock();
		if shared.open >= self.limits.per_server {
			return false;
		}
		shared.open += 1;
		true
	}

	/// Give back a stream [`Self::admit`] counted.
	pub(super) fn release(&self) {
		let mut shared = self.lock();
		shared.open = shared.open.saturating_sub(1);
	}

	/// Streams open now.
	#[cfg(test)]
	pub(crate) fn open_streams(&self) -> usize {
		self.lock().open
	}

	/// Notifications the ring holds.
	#[cfg(test)]
	pub(crate) fn held(&self) -> usize {
		self.lock().ring.len()
	}

	/// The topic and id of every notification the ring holds, oldest first.
	#[cfg(test)]
	pub(super) fn held_ids(&self) -> Vec<(Topic, Uuid)> {
		let shared = self.lock();
		shared
			.ring
			.iter()
			.map(|entry| (entry.topic, entry.id))
			.collect()
	}

	/// Whether the sampler task is running.
	#[cfg(test)]
	pub(crate) fn is_sampling(&self) -> bool {
		self.lock().sampling
	}

	/// Mark the sampler as needed, and say whether the caller has to start it.
	/// Nothing samples while nobody listens.
	pub(super) fn needs_sampler(&self) -> bool {
		let mut shared = self.lock();
		!std::mem::replace(&mut shared.sampling, true)
	}

	/// Whether the sampler goes on. It stops, under the same lock a new
	/// stream counts itself under, once the last stream is gone. Nothing is
	/// watched from then until the next stream opens, so the ring cannot
	/// vouch for what happened in between: it is emptied and its marker is
	/// replaced, which makes every id handed out before unresumable.
	pub(super) fn keep_sampling(&self) -> bool {
		let mut shared = self.lock();
		if shared.open == 0 {
			shared.sampling = false;
			shared.ring.clear();
			shared.marker = (Uuid::now_v7(), shared.next);
		}
		shared.sampling
	}

	/// Append notifications. The oldest ones fall out of the ring.
	pub(super) fn publish(&self, changes: Vec<(Topic, Reach)>) {
		let mut shared = self.lock();
		for (topic, reach) in changes {
			let seq = shared.next;
			shared.next += 1;
			shared.ring.push_back(Entry {
				seq,
				id: Uuid::now_v7(),
				topic,
				reach,
			});
			while shared.ring.len() > self.limits.ring {
				shared.ring.pop_front();
			}
		}
	}

	/// The position a stream opened now starts from: it is told about what
	/// happens from here on.
	pub(super) fn head(&self) -> u64 {
		self.lock().next
	}

	/// The head and the id that stands for it, read together: the id of the
	/// latest notification held, or the ring's marker when it holds none. A
	/// reconnect with that id resumes from exactly that head.
	pub(super) fn checkpoint(&self) -> (u64, Uuid) {
		let shared = self.lock();
		let id = shared.ring.back().map_or(shared.marker.0, |entry| entry.id);
		(shared.next, id)
	}

	/// The position after the notification `id` names, when this hub can still
	/// replay from it. `None` for an id it did not mint (another hub's, a
	/// forged one, text that is no UUID), one the ring no longer holds, or one
	/// from before the ring was emptied.
	pub(super) fn resume_from(&self, id: &str) -> Option<u64> {
		let id = Uuid::parse_str(id).ok()?;
		let shared = self.lock();
		let first = shared.next - shared.ring.len() as u64;
		if let Some(entry) = shared.ring.iter().find(|entry| entry.id == id) {
			return Some(entry.seq + 1);
		}
		(id == shared.marker.0 && shared.marker.1 >= first).then_some(shared.marker.1)
	}

	/// What `principal` has not yet been told, from `cursor`; the new cursor
	/// is [`Self::head`] as read under the same lock.
	pub(super) fn since(&self, cursor: u64, principal: &Principal) -> (u64, Window) {
		let shared = self.lock();
		let first = shared.next - shared.ring.len() as u64;
		if cursor < first {
			return (shared.next, Window::Lagged);
		}
		let skip = (cursor - first) as usize;
		let entries = shared
			.ring
			.iter()
			.skip(skip)
			.filter(|entry| entry.reach.admits(entry.topic, principal))
			.map(|entry| (entry.seq, entry.id, entry.topic))
			.collect();
		(shared.next, Window::Entries(entries))
	}
}

impl ApiState {
	/// Start the sampler when nothing runs it yet.
	pub(super) fn ensure_sampler(&self) {
		if self.events().needs_sampler() {
			tokio::spawn(super::sampler::run(self.clone()));
		}
	}
}

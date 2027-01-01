//! How far ahead a scan looks, and how long it remembers what it sent.

use super::{Event, LATE, State, Trigger};

/// The longest time before a start that the recurring events of a scan are
/// looked for: 53 weeks, which holds any trigger of one year however it is
/// written (`P365D`, `P366D`, `P52W`, `P53W`). A `TRIGGER` duration has no
/// bound of its own.
pub(super) const MAX_LEAD: i64 = 53 * 7 * 86_400;

/// The longest time an alarm of `event` comes before its start, between zero
/// and [`MAX_LEAD`].
pub(super) fn lead(event: &Event) -> i64 {
	event
		.alarms
		.iter()
		.map(|trigger| match *trigger {
			Trigger::Relative { offset, end: false } => offset.saturating_neg(),
			Trigger::Relative { offset, end: true } => {
				offset.saturating_neg().saturating_sub(event.duration)
			}
			Trigger::Absolute(at) => event.start.saturating_sub(at),
		})
		.max()
		.unwrap_or(0)
		.clamp(0, MAX_LEAD)
}

/// The longest time an alarm of `event` comes after its start, between zero
/// and [`MAX_LEAD`].
pub(super) fn lag(event: &Event) -> i64 {
	event
		.alarms
		.iter()
		.map(|trigger| match *trigger {
			Trigger::Relative { offset, end: false } => offset,
			Trigger::Relative { offset, end: true } => offset.saturating_add(event.duration),
			Trigger::Absolute(at) => at.saturating_sub(event.start),
		})
		.max()
		.unwrap_or(0)
		.clamp(0, MAX_LEAD)
}

impl State {
	/// Keep that the alarm `key` went out at `now` and can be due until
	/// `until`.
	pub(super) fn record(&mut self, key: String, now: i64, until: i64) {
		self.until.insert(key.clone(), until);
		self.sent.insert(key, now);
	}

	/// Forget the alarms that can no longer become due at `now`, and tell
	/// whether any was. An alarm kept without its limit, as earlier versions
	/// wrote it, is held for the longest lead after it went out.
	pub(super) fn prune(&mut self, now: i64) -> bool {
		let before = self.sent.len();
		let until = &mut self.until;
		self.sent.retain(|key, sent| {
			now < until
				.get(key)
				.copied()
				.unwrap_or_else(|| sent.saturating_add(MAX_LEAD + LATE))
		});
		until.retain(|key, _| self.sent.contains_key(key));
		before != self.sent.len()
	}
}

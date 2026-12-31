//! The connections open on the listeners and how long they lasted.
//! Process-wide, like the failed accepts, so that no accept loop has to carry
//! a handle.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use super::histogram::{self, Histogram};
use super::render::{Family, Sample};

/// The protocol of a connection, a fixed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
	Smtp,
	Submission,
	Imap,
	Pop3,
	ManageSieve,
	Http,
}

impl Protocol {
	/// Every protocol, in the order of its discriminant.
	const ALL: [Protocol; 6] = [
		Protocol::Smtp,
		Protocol::Submission,
		Protocol::Imap,
		Protocol::Pop3,
		Protocol::ManageSieve,
		Protocol::Http,
	];

	fn label(self) -> &'static str {
		match self {
			Protocol::Smtp => "smtp",
			Protocol::Submission => "submission",
			Protocol::Imap => "imap",
			Protocol::Pop3 => "pop3",
			Protocol::ManageSieve => "managesieve",
			Protocol::Http => "http",
		}
	}
}

static ACTIVE: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
static DURATIONS: [Histogram; 6] = [const { Histogram::new() }; 6];

/// One connection being served: counted while this lives, timed when it goes.
#[derive(Debug)]
pub(crate) struct Open {
	protocol: Protocol,
	since: Instant,
}

/// Count a connection of `protocol` as open until the value is dropped.
pub(crate) fn open(protocol: Protocol) -> Open {
	ACTIVE[protocol as usize].fetch_add(1, Ordering::Relaxed);
	Open {
		protocol,
		since: Instant::now(),
	}
}

impl Drop for Open {
	fn drop(&mut self) {
		let index = self.protocol as usize;
		ACTIVE[index].fetch_sub(1, Ordering::Relaxed);
		DURATIONS[index].observe(&histogram::SESSION, self.since.elapsed());
	}
}

/// The open connections and the session durations, by protocol.
pub(super) fn families() -> [Family; 2] {
	let labels = |protocol: Protocol| BTreeMap::from([("protocol", protocol.label().to_string())]);
	let active = Protocol::ALL
		.into_iter()
		.map(|protocol| {
			let value = ACTIVE[protocol as usize].load(Ordering::Relaxed);
			Sample::new(labels(protocol), value)
		})
		.collect();
	let durations = Protocol::ALL
		.into_iter()
		.flat_map(|protocol| {
			DURATIONS[protocol as usize].samples(&histogram::SESSION, &labels(protocol))
		})
		.collect();
	[
		Family::gauge(
			"mail_connections_active",
			"Connections open now, by protocol.",
			active,
		),
		Family::histogram(
			"mail_session_duration_seconds",
			"How long connections lasted, by protocol.",
			durations,
		),
	]
}

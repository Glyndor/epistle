//! Histograms of durations with fixed buckets, so that their cardinality is
//! known before anything is measured.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Number;

use super::render::Sample;

/// How many bounded buckets every histogram has.
const BOUNDS: usize = 12;

/// The upper bounds of one histogram: in milliseconds, and as the `le` label
/// writes them in seconds.
pub(super) type Bounds = [(u64, &'static str); BOUNDS];

/// From a message queued to its delivery, one second to five days.
pub(super) const DELIVERY: Bounds = [
	(1_000, "1"),
	(5_000, "5"),
	(15_000, "15"),
	(60_000, "60"),
	(300_000, "300"),
	(900_000, "900"),
	(3_600_000, "3600"),
	(14_400_000, "14400"),
	(43_200_000, "43200"),
	(86_400_000, "86400"),
	(172_800_000, "172800"),
	(432_000_000, "432000"),
];

/// How long a connection lasts, a tenth of a second to two hours.
pub(super) const SESSION: Bounds = [
	(100, "0.1"),
	(500, "0.5"),
	(1_000, "1"),
	(5_000, "5"),
	(15_000, "15"),
	(30_000, "30"),
	(60_000, "60"),
	(300_000, "300"),
	(900_000, "900"),
	(1_800_000, "1800"),
	(3_600_000, "3600"),
	(7_200_000, "7200"),
];

/// The observations of one histogram. The last slot counts the ones over every
/// bound, so the count is the sum of the slots and never disagrees with them.
#[derive(Debug)]
pub(super) struct Histogram {
	slots: [AtomicU64; BOUNDS + 1],
	sum_millis: AtomicU64,
}

impl Default for Histogram {
	fn default() -> Self {
		Self::new()
	}
}

impl Histogram {
	pub(super) const fn new() -> Self {
		Self {
			slots: [const { AtomicU64::new(0) }; BOUNDS + 1],
			sum_millis: AtomicU64::new(0),
		}
	}

	pub(super) fn observe(&self, bounds: &Bounds, took: Duration) {
		let millis = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
		let slot = bounds
			.iter()
			.position(|(bound, _)| millis <= *bound)
			.unwrap_or(BOUNDS);
		self.slots[slot].fetch_add(1, Ordering::Relaxed);
		super::add_saturating(&self.sum_millis, millis);
	}

	/// The cumulative buckets, the sum in seconds and the count, each sample
	/// carrying `labels`.
	pub(super) fn samples(
		&self,
		bounds: &Bounds,
		labels: &BTreeMap<&'static str, String>,
	) -> Vec<Sample> {
		let les = bounds.iter().map(|(_, le)| *le).chain(["+Inf"]);
		let mut total = 0u64;
		let mut samples: Vec<Sample> = les
			.zip(&self.slots)
			.map(|(le, slot)| {
				total = total.saturating_add(slot.load(Ordering::Relaxed));
				let mut labels = labels.clone();
				labels.insert("le", le.to_string());
				Sample::series("_bucket", labels, total.into())
			})
			.collect();
		let sum = seconds(self.sum_millis.load(Ordering::Relaxed));
		samples.push(Sample::series("_sum", labels.clone(), sum));
		samples.push(Sample::series("_count", labels.clone(), total.into()));
		samples
	}
}

/// Milliseconds as seconds, a whole number of them written without a fraction.
fn seconds(millis: u64) -> Number {
	if millis.is_multiple_of(1000) {
		return (millis / 1000).into();
	}
	// A quotient of two finite numbers, the second not zero, is finite.
	Number::from_f64(millis as f64 / 1000.0).unwrap_or_else(|| (millis / 1000).into())
}

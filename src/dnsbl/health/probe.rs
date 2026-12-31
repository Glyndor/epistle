//! One probe of one zone with the test entries of RFC 5782 section 5.

use std::net::IpAddr;
use std::task::Poll;
use std::time::Duration;

use super::{Target, Test, Verdict};
use crate::dnsbl::own::LOOKUP_TIMEOUT_SECS;
use crate::dnsbl::{AnswerClass, classify_answer};
use crate::spf::{DnsFailure, DnsLookup};

/// Most zones probed at once.
const MAX_PARALLEL_PROBES: usize = 8;

/// The answer to one test entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
	/// The test entry that was asked for, without the zone.
	pub(crate) entry: &'static str,
	/// The addresses that came back, or the failure.
	pub(crate) addresses: Result<Vec<IpAddr>, DnsFailure>,
}

/// What a zone answered for both of its test entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Probe {
	/// The entry every list has to publish.
	pub(crate) listed: Answer,
	/// The entry no list may publish.
	pub(crate) unlisted: Answer,
	/// What the two answers say about the zone.
	pub(crate) verdict: Verdict,
}

/// Probe every target, at most [`MAX_PARALLEL_PROBES`] at once, so a resolver
/// that does not answer costs a timeout for every such batch and not one for
/// every lookup. The probes come back in the order of the targets.
pub(crate) async fn probe_all(targets: &[Target], dns: &dyn DnsLookup) -> Vec<Probe> {
	let mut waiting = targets.iter().enumerate();
	let mut running = Vec::with_capacity(MAX_PARALLEL_PROBES);
	let mut done = Vec::with_capacity(targets.len());
	std::future::poll_fn(|context| {
		loop {
			while running.len() < MAX_PARALLEL_PROBES {
				let Some((index, target)) = waiting.next() else {
					break;
				};
				running.push((index, Box::pin(probe(&target.zone, target.test, dns))));
			}
			let finished = done.len();
			running.retain_mut(|(index, probe)| match probe.as_mut().poll(context) {
				Poll::Ready(probe) => {
					done.push((*index, probe));
					false
				}
				Poll::Pending => true,
			});
			// A finished probe frees a place that is filled and polled now.
			if done.len() == finished {
				break;
			}
		}
		if done.len() == targets.len() {
			Poll::Ready(())
		} else {
			Poll::Pending
		}
	})
	.await;
	done.sort_unstable_by_key(|(index, _)| *index);
	done.into_iter().map(|(_, probe)| probe).collect()
}

/// Probe `zone` for the lookups of kind `test`.
pub(crate) async fn probe(zone: &str, test: Test, dns: &dyn DnsLookup) -> Probe {
	let (listed, unlisted) = match test {
		Test::Ip => (("127.0.0.2", "2.0.0.127"), ("127.0.0.1", "1.0.0.127")),
		Test::Name => (("test", "test"), ("invalid", "invalid")),
	};
	let (listed, unlisted) = tokio::join!(
		ask(listed.0, listed.1, zone, dns),
		ask(unlisted.0, unlisted.1, zone, dns)
	);
	let verdict = verdict(&listed.addresses, &unlisted.addresses);
	Probe {
		listed,
		unlisted,
		verdict,
	}
}

async fn ask(entry: &'static str, label: &str, zone: &str, dns: &dyn DnsLookup) -> Answer {
	let query = format!("{label}.{zone}");
	let addresses = tokio::time::timeout(
		Duration::from_secs(LOOKUP_TIMEOUT_SECS),
		dns.addresses(&query),
	)
	.await
	.unwrap_or(Err(DnsFailure::Temporary));
	Answer { entry, addresses }
}

/// A listed negative entry wins over everything: whatever else fails, the
/// zone refuses mail it must not.
fn verdict(
	listed: &Result<Vec<IpAddr>, DnsFailure>,
	unlisted: &Result<Vec<IpAddr>, DnsFailure>,
) -> Verdict {
	let class = |answer: &Result<Vec<IpAddr>, DnsFailure>| {
		answer
			.as_ref()
			.ok()
			.map(|addresses| classify_answer(addresses))
	};
	let (listed, unlisted) = (class(listed), class(unlisted));
	match (listed, unlisted) {
		(_, Some(AnswerClass::Listed)) => Verdict::ListsEverything,
		(Some(AnswerClass::Error), _) | (_, Some(AnswerClass::Error)) => Verdict::Refused,
		(None, _) | (_, None) => Verdict::Unreachable,
		(Some(AnswerClass::Ignored), _) => Verdict::NotListing,
		(Some(AnswerClass::Listed), Some(AnswerClass::Ignored)) => Verdict::Ok,
	}
}

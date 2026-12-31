//! One check round: a listing is counted once, an unknown answer is never
//! clean, and a relisting after a delisting is counted again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Mutex;

use super::*;
use crate::spf::DnsFailure;

type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

/// Resolver whose answers the test rewrites between rounds.
struct Dns {
	listed: Mutex<HashMap<String, bool>>,
	failing: Mutex<bool>,
}

impl Dns {
	fn new() -> Self {
		Dns {
			listed: Mutex::new(HashMap::new()),
			failing: Mutex::new(false),
		}
	}
	fn list(&self, name: &str, on: bool) {
		self.listed.lock().expect("lock").insert(name.into(), on);
	}
	fn fail(&self, on: bool) {
		*self.failing.lock().expect("lock") = on;
	}
}

impl DnsLookup for Dns {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, name: &str) -> Fut<'_, Vec<IpAddr>> {
		let failing = *self.failing.lock().expect("lock");
		let listed = self
			.listed
			.lock()
			.expect("lock")
			.get(name)
			.copied()
			.unwrap_or(false);
		Box::pin(async move {
			if failing {
				return Err(DnsFailure::Temporary);
			}
			Ok(if listed {
				vec!["127.0.0.2".parse().expect("ip")]
			} else {
				Vec::new()
			})
		})
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

const NAME: &str = "34.216.184.93.bl.example";

fn count(metrics: &Metrics) -> u64 {
	metrics.snapshot()["own_ip_blocklisted"]
}

struct Rig {
	addresses: Vec<IpAddr>,
	zones: Vec<String>,
	dns: Dns,
	state: State,
	metrics: Metrics,
	dir: tempfile::TempDir,
	paused: Paused,
}

impl Rig {
	fn new() -> Self {
		Rig {
			addresses: vec!["93.184.216.34".parse().expect("ip")],
			zones: vec!["bl.example".into()],
			dns: Dns::new(),
			state: State::default(),
			metrics: Metrics::new(),
			dir: tempfile::tempdir().expect("tempdir"),
			paused: Paused::default(),
		}
	}
	async fn round(&mut self) {
		round(
			&self.addresses,
			&self.zones,
			&self.dns,
			&mut self.state,
			&self.metrics,
			self.dir.path(),
			&self.paused,
		)
		.await;
	}
}

#[tokio::test]
async fn a_listed_address_is_counted_once_across_rounds() {
	let mut rig = Rig::new();
	rig.dns.list(NAME, true);
	for _ in 0..3 {
		rig.round().await;
	}
	assert_eq!(count(&rig.metrics), 1);
	let listings = rig.metrics.own_ip_listings();
	assert_eq!(listings.len(), 1);
	assert_eq!(listings[0].zone, "bl.example");
	let saved = own::load(rig.dir.path()).expect("load").expect("saved");
	assert_eq!(saved.listings.len(), 1);
}

#[tokio::test]
async fn an_unlisted_address_counts_nothing() {
	let mut rig = Rig::new();
	rig.round().await;
	assert_eq!(count(&rig.metrics), 0);
	assert!(rig.metrics.own_ip_listings().is_empty());
	let saved = own::load(rig.dir.path()).expect("load").expect("saved");
	assert_eq!(
		saved.check(rig.addresses[0]).expect("check").status,
		Status::NotListed
	);
}

#[tokio::test]
async fn a_failing_lookup_is_unknown_and_counts_nothing() {
	let mut rig = Rig::new();
	rig.dns.fail(true);
	rig.round().await;
	assert_eq!(count(&rig.metrics), 0);
	let saved = own::load(rig.dir.path()).expect("load").expect("saved");
	assert_eq!(
		saved.check(rig.addresses[0]).expect("check").status,
		Status::Unknown
	);
}

#[tokio::test]
async fn a_failure_while_listed_does_not_count_it_again() {
	let mut rig = Rig::new();
	rig.dns.list(NAME, true);
	rig.round().await;
	rig.dns.fail(true);
	rig.round().await;
	rig.dns.fail(false);
	rig.round().await;
	assert_eq!(count(&rig.metrics), 1);
}

#[tokio::test]
async fn a_relisting_after_a_delisting_is_counted_again() {
	let mut rig = Rig::new();
	rig.dns.list(NAME, true);
	rig.round().await;
	rig.dns.list(NAME, false);
	rig.round().await;
	assert_eq!(count(&rig.metrics), 1);
	assert!(rig.metrics.own_ip_listings().is_empty());
	rig.dns.list(NAME, true);
	rig.round().await;
	assert_eq!(count(&rig.metrics), 2);
}

#[tokio::test]
async fn a_paused_zone_is_not_queried_and_leaves_the_address_unknown() {
	let mut rig = Rig::new();
	rig.dns.list(NAME, true);
	rig.paused.replace(std::collections::HashSet::from([(
		Test::Ip,
		"bl.example".to_string(),
	)]));
	rig.round().await;
	let saved = own::load(rig.dir.path()).expect("load").expect("saved");
	assert_eq!(saved.checks[0].status, Status::Unknown);
	assert_eq!(count(&rig.metrics), 0);
}

#[test]
fn a_round_waits_for_its_save_without_holding_the_async_worker() {
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_time()
		.max_blocking_threads(1)
		.build()
		.expect("runtime");
	runtime.block_on(async {
		// The only blocking thread is taken, so the save cannot run yet.
		let (release, held) = std::sync::mpsc::channel::<()>();
		let busy = tokio::task::spawn_blocking(move || held.recv());
		let mut rig = Rig::new();
		{
			let mut round = std::pin::pin!(rig.round());
			let first =
				std::future::poll_fn(|cx| std::task::Poll::Ready(round.as_mut().poll(cx))).await;
			assert!(first.is_pending(), "the save ran on the async worker");
			release.send(()).expect("release");
			round.await;
		}
		busy.await.expect("join").expect("released");
		assert!(own::load(rig.dir.path()).expect("load").is_some());
	});
}

/// Lists `NAME`, records every query and pauses `bl.example` while the query
/// for `pause_on` is being answered.
struct Pausing {
	pause_on: &'static str,
	paused: Paused,
	asked: Mutex<Vec<String>>,
}

impl Pausing {
	fn new(pause_on: &'static str, paused: &Paused) -> Self {
		Pausing {
			pause_on,
			paused: paused.clone(),
			asked: Mutex::new(Vec::new()),
		}
	}
	fn asked_of_the_paused_zone(&self) -> usize {
		self.asked
			.lock()
			.expect("lock")
			.iter()
			.filter(|name| name.ends_with(".bl.example"))
			.count()
	}
}

fn pause(paused: &Paused) {
	paused.replace(std::collections::HashSet::from([(
		Test::Ip,
		"bl.example".to_string(),
	)]));
}

impl DnsLookup for Pausing {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, name: &str) -> Fut<'_, Vec<IpAddr>> {
		self.asked.lock().expect("lock").push(name.to_string());
		if name == self.pause_on {
			pause(&self.paused);
		}
		let listed = name == NAME;
		Box::pin(async move {
			Ok(if listed {
				vec!["127.0.0.2".parse().expect("ip")]
			} else {
				Vec::new()
			})
		})
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

#[tokio::test]
async fn a_listing_answered_after_its_zone_is_paused_is_discarded() {
	let mut rig = Rig::new();
	let dns = Pausing::new(NAME, &rig.paused);
	round(
		&rig.addresses,
		&rig.zones,
		&dns,
		&mut rig.state,
		&rig.metrics,
		rig.dir.path(),
		&rig.paused,
	)
	.await;
	assert_eq!(rig.state.checks[0].status, Status::Unknown);
	assert_eq!(count(&rig.metrics), 0);
	assert!(rig.metrics.own_ip_listings().is_empty());
	assert_eq!(dns.asked_of_the_paused_zone(), 1);
}

#[tokio::test]
async fn a_zone_paused_between_two_addresses_is_not_queried_for_the_second() {
	let mut rig = Rig::new();
	rig.addresses = vec![
		"93.184.216.35".parse().expect("ip"),
		"2001:db8::1".parse().expect("ip"),
	];
	rig.zones.push("other.example".into());
	// The first address has its answer from `bl.example` when the pause comes.
	let dns = Pausing::new("35.216.184.93.other.example", &rig.paused);
	round(
		&rig.addresses,
		&rig.zones,
		&dns,
		&mut rig.state,
		&rig.metrics,
		rig.dir.path(),
		&rig.paused,
	)
	.await;
	let status = |index: usize| rig.state.check(rig.addresses[index]).expect("check").status;
	assert_eq!(status(0), Status::NotListed);
	assert_eq!(status(1), Status::Unknown);
	assert_eq!(dns.asked_of_the_paused_zone(), 1);
}

#[tokio::test]
async fn one_paused_zone_beside_a_clean_one_leaves_the_address_unknown() {
	let mut rig = Rig::new();
	rig.zones.push("other.example".into());
	pause(&rig.paused);
	rig.round().await;
	assert_eq!(rig.state.checks[0].status, Status::Unknown);
}

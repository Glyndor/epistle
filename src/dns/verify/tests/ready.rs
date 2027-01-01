//! `ready` follows the required records only, and lookups run a few at a
//! time.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::concurrent::{Pending, bounded};
use super::zone::{Zone, config};
use crate::dns::verify::{Plan, verify};

async fn readiness(change: impl FnOnce(&mut Zone)) -> Vec<(bool, Option<bool>)> {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let plan = Plan::of(&config, &config.domains, true).expect("plan");
	let mut zone = Zone::published(&plan);
	change(&mut zone);
	verify(&plan, &zone)
		.await
		.iter()
		.map(|report| (report.ok(), report.ready()))
		.collect()
}

#[tokio::test]
async fn a_missing_optional_record_leaves_the_name_ready() {
	let found = readiness(|zone| {
		zone.srv.clear();
		zone.values.clear();
	})
	.await;
	assert_eq!(found, [(false, Some(true)), (false, Some(true))]);
}

#[tokio::test]
async fn a_required_record_that_is_missing_makes_the_name_not_ready() {
	let found = readiness(|zone| zone.mx.clear()).await;
	assert_eq!(found, [(true, Some(true)), (false, Some(false))]);
}

#[tokio::test]
async fn a_missing_dkim_key_makes_the_domain_not_ready() {
	let found = readiness(|zone| {
		zone.txt.remove("ed1._domainkey.example.org");
	})
	.await;
	assert_eq!(found, [(true, Some(true)), (false, Some(false))]);
}

/// The domain goes with it: its SPF record authorises the server through the
/// names that no longer resolve.
#[tokio::test]
async fn a_hostname_without_addresses_makes_the_host_not_ready() {
	let found = readiness(|zone| zone.addresses.clear()).await;
	assert_eq!(found, [(false, Some(false)), (false, Some(false))]);
}

#[tokio::test]
async fn a_required_record_that_cannot_be_looked_up_leaves_it_unknown() {
	let found = readiness(|zone| zone.broken.push("_dmarc.example.org".to_string())).await;
	assert_eq!(found, [(true, Some(true)), (true, None)]);
}

#[tokio::test]
async fn with_every_lookup_failing_nothing_is_known() {
	let found = readiness(|zone| zone.fail = true).await;
	assert_eq!(found, [(true, None), (true, None)]);
}

#[tokio::test]
async fn lookups_run_a_few_at_a_time_and_keep_their_order() {
	let running = AtomicUsize::new(0);
	let peak = AtomicUsize::new(0);
	let mut futures: Vec<Pending<'_, usize>> = Vec::new();
	for n in 0..20 {
		let (running, peak) = (&running, &peak);
		futures.push(Box::pin(async move {
			let now = running.fetch_add(1, Ordering::SeqCst) + 1;
			peak.fetch_max(now, Ordering::SeqCst);
			tokio::task::yield_now().await;
			running.fetch_sub(1, Ordering::SeqCst);
			n
		}));
	}
	assert_eq!(bounded(futures, 3).await, (0..20).collect::<Vec<_>>());
	assert_eq!(peak.load(Ordering::SeqCst), 3);
}

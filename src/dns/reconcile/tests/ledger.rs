//! What the ledger claims: only what epistle really published.

use std::time::Duration;

use super::run::{block, harness, publish, read};
use super::support::{holds, txt};
use super::*;
use crate::dns::lockdown::tests::support::Zone;
use crate::dns::provider::DnsProvider;
use crate::dns::reconcile::{apply, store};

fn spf() -> DnsRecord {
	txt("example.org", "v=spf1 mx -all")
}

/// A write that failed must not leave a claim in the ledger: the ledger is
/// the only proof of ownership, and a record epistle never published would
/// be taken away from whoever published it later.
#[test]
fn a_write_that_failed_leaves_the_ledger_without_a_claim() {
	/// A provider that refuses every write: nothing goes out.
	struct Refuses(Zone);
	impl DnsProvider for Refuses {
		fn upsert(&self, _zone: &str, _record: DnsRecord) -> crate::dns::provider::Op<'_> {
			Box::pin(async {
				Err(crate::dns::provider::ProviderError::Remote(
					"the provider refused the write".into(),
				))
			})
		}
		fn delete(&self, zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
			self.0.delete(zone, record)
		}
		fn list(&self, zone: &str) -> crate::dns::provider::ListOp<'_> {
			self.0.list(zone)
		}
	}
	let h = harness();
	let provider = Refuses(Zone::default());
	let report = publish(&h, &provider, read(&h, &provider, &[spf()]));
	assert!(report.failure.is_some(), "{:?}", report.failure);
	let ledger = store::load(&h.config.data_dir, "example.org").expect("ledger");
	assert!(
		ledger.entries.is_empty(),
		"the ledger must not claim a record that was never written: {:#?}",
		ledger.entries
	);
	// Another account publishes the same value, and the configuration no
	// longer needs it: the run must not take it away.
	provider.0.records.lock().unwrap().push(spf());
	let report = publish(&h, &provider, read(&h, &provider, &[]));
	assert!(report.failure.is_none(), "{:?}", report.failure);
	assert!(
		holds(&provider.0.snapshot(), &spf()),
		"a record of somebody else must stay"
	);
}

/// A run that stops while an update is in flight leaves the value it
/// replaces in the ledger as epistle's own, so the next run finishes the
/// update instead of taking the old value for somebody else's.
#[test]
fn an_update_cut_short_is_finished_by_the_next_run() {
	/// A provider whose writes never answer.
	struct Silent(Zone);
	impl DnsProvider for Silent {
		fn upsert(&self, _zone: &str, _record: DnsRecord) -> crate::dns::provider::Op<'_> {
			Box::pin(std::future::pending::<
				Result<(), crate::dns::provider::ProviderError>,
			>())
		}
		fn delete(&self, zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
			self.0.delete(zone, record)
		}
		fn list(&self, zone: &str) -> crate::dns::provider::ListOp<'_> {
			self.0.list(zone)
		}
	}
	let h = harness();
	let zone = Zone::default();
	let old = spf();
	let first = publish(&h, &zone, read(&h, &zone, std::slice::from_ref(&old)));
	assert!(first.failure.is_none(), "{:?}", first.failure);
	let new = txt("example.org", "v=spf1 include:_spf.example.net -all");
	let silent = Silent(zone);
	let survey = read(&h, &silent, std::slice::from_ref(&new));
	let target = apply::Target {
		provider: &silent,
		data_dir: &h.config.data_dir,
		hostname: &h.config.hostname,
		timeout: Duration::from_secs(5),
		now: 1_800_000_000,
	};
	// The run is dropped while its write is in flight, as a stop would.
	let cut = block(async {
		tokio::time::timeout(
			Duration::from_millis(100),
			apply::apply(&target, survey.zones),
		)
		.await
	});
	assert!(cut.is_err(), "the write must still be in flight");
	let ledger = store::load(&h.config.data_dir, "example.org").expect("ledger");
	assert!(
		ledger.owns(&old),
		"the value being replaced stays epistle's own until the write is confirmed"
	);
	// The zone still holds the old value, so the next run replaces it.
	let next = read(&h, &silent, std::slice::from_ref(&new));
	assert_eq!(
		next.zones[0].plan.entries[0].action,
		Action::Update,
		"{:?}",
		next.zones[0].plan.entries
	);
	let report = publish(&h, &silent.0, next);
	assert!(report.failure.is_none(), "{:?}", report.failure);
	assert!(holds(&silent.0.snapshot(), &new));
	let ledger = store::load(&h.config.data_dir, "example.org").expect("ledger");
	assert!(ledger.owns(&new));
	assert!(
		!ledger.owns(&old),
		"the replaced value is no longer claimed once the write is confirmed"
	);
}

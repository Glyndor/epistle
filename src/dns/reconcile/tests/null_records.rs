//! The null SPF and null MX as state: a run against a zone in memory
//! publishes them, a later run covers what was added since, and what stops
//! needing them loses them. Nothing reaches a real DNS service.

use std::path::Path;

use super::run::{Harness, publish, read, read_scoped};
use super::support::{holds, rec, txt};
use super::*;
use crate::config::Config;
use crate::dns::lockdown::tests::support::{Zone, a};
use crate::dns::provider::DnsProvider;
use crate::dns::reconcile::store;
use crate::dns::rrset::same_record;

fn spf_null(name: &str) -> DnsRecord {
	txt(name, "v=spf1 -all")
}

fn mx_null(name: &str) -> DnsRecord {
	rec(name, RecordKind::Mx, "0 .")
}

fn apex() -> Vec<DnsRecord> {
	vec![
		txt("example.org", "v=spf1 mx -all"),
		rec("example.org", RecordKind::Mx, "10 mail.example.org"),
	]
}

fn config_in(dir: &Path, extra: &str) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {dir:?}\ndomains = ['example.org']\n\
		 [dns]\nprovider = 'cloudflare'\nzone = 'example.org'\ntoken = 'inline-token'\n{extra}"
	))
	.expect("config")
}

fn harness_with(extra: &str) -> Harness {
	let dir = tempfile::tempdir().expect("directory");
	let config = config_in(dir.path(), extra);
	Harness { _dir: dir, config }
}

fn on() -> Harness {
	harness_with("[dns_publish]\nnull_records = true\nsenders = ['news.example.org']\n")
}

/// The same data directory with another configuration.
fn reconfigured(h: &Harness, extra: &str) -> Harness {
	Harness {
		_dir: tempfile::tempdir().expect("directory"),
		config: config_in(&h.config.data_dir, extra),
	}
}

/// A zone whose provider removes one value at a name and leaves the other
/// records there alone, as the providers that match by value do.
struct ByValue(Zone);

impl DnsProvider for ByValue {
	fn upsert(&self, zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
		self.0.upsert(zone, record)
	}
	fn delete(&self, zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
		self.0.delete(zone, record)
	}
	fn delete_exact(&self, _zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
		self.0
			.records
			.lock()
			.unwrap()
			.retain(|r| !same_record(r, &record));
		Box::pin(async { Ok::<(), crate::dns::provider::ProviderError>(()) })
	}
	fn list(&self, zone: &str) -> crate::dns::provider::ListOp<'_> {
		self.0.list(zone)
	}
}

fn run(h: &Harness, zone: &Zone) {
	let report = publish(h, zone, read(h, zone, &apex()));
	assert!(report.failure.is_none(), "{:?}", report.failure);
}

#[test]
fn a_run_publishes_the_null_records_at_every_depth_and_a_second_run_changes_nothing() {
	let h = on();
	let zone = Zone::with(vec![a("www.example.org"), a("x.y.z.example.org")]);
	run(&h, &zone);
	let now = zone.snapshot();
	for name in ["www.example.org", "x.y.z.example.org", "y.z.example.org"] {
		assert!(holds(&now, &spf_null(name)), "{name} null SPF");
		assert!(holds(&now, &mx_null(name)), "{name} null MX");
	}
	assert!(holds(&now, &spf_null("*.example.org")), "the wildcard");
	let ledger = store::load(&h.config.data_dir, "example.org").expect("ledger");
	assert!(ledger.owns(&spf_null("www.example.org")));
	let again = read(&h, &zone, &apex());
	assert!(!again.changes(), "a second run must change nothing");
}

#[test]
fn a_name_added_to_the_zone_later_is_covered_on_the_next_run() {
	let h = on();
	let zone = Zone::with(vec![a("www.example.org")]);
	run(&h, &zone);
	zone.records.lock().unwrap().push(a("blog.example.org"));
	run(&h, &zone);
	let now = zone.snapshot();
	assert!(holds(&now, &spf_null("blog.example.org")));
	assert!(holds(&now, &mx_null("blog.example.org")));
}

#[test]
fn a_name_that_becomes_a_sender_loses_only_what_epistle_published() {
	let h = on();
	let zone = Zone::with(vec![a("shop.example.org"), a("www.example.org")]);
	run(&h, &zone);
	assert!(holds(&zone.snapshot(), &spf_null("shop.example.org")));
	let later = reconfigured(
		&h,
		"[dns_publish]\nnull_records = true\nsenders = ['shop.example.org']\n",
	);
	run(&later, &zone);
	let now = zone.snapshot();
	assert!(!holds(&now, &spf_null("shop.example.org")));
	assert!(!holds(&now, &mx_null("shop.example.org")));
	assert!(holds(&now, &spf_null("www.example.org")), "the others stay");
}

#[test]
fn a_name_that_gets_an_spf_of_its_own_is_left_with_it_alone() {
	let h = on();
	let zone = Zone::with(vec![a("app.example.org")]);
	run(&h, &zone);
	let theirs = txt("app.example.org", "v=spf1 include:_spf.example.net -all");
	{
		let mut records = zone.records.lock().unwrap();
		records.retain(|r| !(r.name == "app.example.org" && r.value == "v=spf1 -all"));
		records.push(theirs.clone());
	}
	run(&h, &zone);
	let now = zone.snapshot();
	assert!(holds(&now, &theirs), "their SPF is never touched");
	assert!(!holds(&now, &mx_null("app.example.org")), "ours is retired");
}

#[test]
fn a_delegated_subdomain_is_left_intact() {
	let h = on();
	let zone = Zone::with(vec![
		a("www.example.org"),
		rec("sub.example.org", RecordKind::Ns, "ns.elsewhere.test"),
		a("host.sub.example.org"),
		a("x.y.sub.example.org"),
	]);
	let under = |records: &[DnsRecord]| -> Vec<String> {
		let mut lines: Vec<String> = records
			.iter()
			.filter(|r| r.name == "sub.example.org" || r.name.ends_with(".sub.example.org"))
			.map(|r| format!("{} {} {}", r.name, r.kind.as_str(), r.value))
			.collect();
		lines.sort();
		lines
	};
	let before = under(&zone.snapshot());
	run(&h, &zone);
	assert_eq!(under(&zone.snapshot()), before);
	assert!(holds(&zone.snapshot(), &spf_null("www.example.org")));
}

#[test]
fn without_the_option_nothing_is_published() {
	let h = harness_with("");
	let zone = Zone::with(vec![a("www.example.org")]);
	run(&h, &zone);
	assert!(!holds(&zone.snapshot(), &spf_null("www.example.org")));
}

#[test]
fn a_scoped_run_only_touches_its_domain() {
	let h = on();
	let zone = Zone::with(vec![a("www.example.org")]);
	let survey = read_scoped(&h, &zone, &apex(), Some("other.test")).expect("read");
	let report = publish(&h, &zone, survey);
	assert!(report.applied.is_empty());
	assert!(!holds(&zone.snapshot(), &spf_null("www.example.org")));
}

/// The operator adds an SPF at a name that has our null SPF: ours is
/// withdrawn by its value and theirs stays.
#[test]
fn a_null_spf_of_ours_is_withdrawn_when_the_operator_adds_an_spf() {
	let h = on();
	let zone = Zone::with(vec![a("app.example.org")]);
	run(&h, &zone);
	let theirs = txt("app.example.org", "v=spf1 include:_spf.example.net -all");
	zone.records.lock().unwrap().push(theirs.clone());
	let provider = ByValue(zone);
	let report = publish(&h, &provider, read(&h, &provider, &apex()));
	assert!(report.failure.is_none(), "{:?}", report.failure);
	let now = provider.0.snapshot();
	assert!(
		!holds(&now, &spf_null("app.example.org")),
		"ours is withdrawn"
	);
	assert!(holds(&now, &theirs), "their SPF is never touched");
}

/// The operator adds an MX at a name that has our null MX: ours is
/// withdrawn by its value and theirs stays.
#[test]
fn a_null_mx_of_ours_is_withdrawn_when_the_operator_adds_an_mx() {
	let h = on();
	let zone = Zone::with(vec![a("app.example.org")]);
	run(&h, &zone);
	let theirs = rec("app.example.org", RecordKind::Mx, "10 mx.example.net");
	zone.records.lock().unwrap().push(theirs.clone());
	let provider = ByValue(zone);
	let report = publish(&h, &provider, read(&h, &provider, &apex()));
	assert!(report.failure.is_none(), "{:?}", report.failure);
	let now = provider.0.snapshot();
	assert!(
		!holds(&now, &mx_null("app.example.org")),
		"ours is withdrawn"
	);
	assert!(holds(&now, &theirs), "their MX is never touched");
}

/// A provider that cannot remove one value leaves our null SPF beside the
/// operator's record, and a run does not fail for it.
#[test]
fn a_null_spf_next_to_the_operators_stays_when_the_provider_cannot_match_by_value() {
	let h = on();
	let zone = Zone::with(vec![a("app.example.org")]);
	run(&h, &zone);
	let theirs = txt("app.example.org", "v=spf1 include:_spf.example.net -all");
	zone.records.lock().unwrap().push(theirs.clone());
	let report = publish(&h, &zone, read(&h, &zone, &apex()));
	assert!(report.failure.is_none(), "{:?}", report.failure);
	let now = zone.snapshot();
	assert!(holds(&now, &spf_null("app.example.org")), "left as is");
	assert!(holds(&now, &theirs), "their SPF is never touched");
}

/// The removal a provider that cannot match by value leaves undone is
/// reported with the run, with the value to delete by hand.
#[test]
fn a_null_record_the_provider_cannot_remove_by_value_is_reported_by_the_run() {
	let h = on();
	let zone = Zone::with(vec![a("app.example.org")]);
	run(&h, &zone);
	let theirs = txt("app.example.org", "v=spf1 include:_spf.example.net -all");
	zone.records.lock().unwrap().push(theirs);
	let report = publish(&h, &zone, read(&h, &zone, &apex()));
	assert!(report.failure.is_none(), "{:?}", report.failure);
	// The null MX has its name to itself, so it may go; the null SPF does not.
	assert!(
		report
			.applied
			.iter()
			.all(|(_, entry)| !same_record(&entry.record, &spf_null("app.example.org"))),
		"{:?}",
		report.applied
	);
	assert_eq!(report.manual.len(), 1, "{:?}", report.manual);
	let (_, entry) = &report.manual[0];
	assert_eq!(entry.action, Action::Remove);
	assert!(same_record(&entry.record, &spf_null("app.example.org")));
	assert!(entry.reason.contains("v=spf1 -all"), "{}", entry.reason);
}

/// A provider whose removal of one value fails for a reason other than the
/// one it cannot match by value: a remote error.
struct Failing<'a>(&'a Zone);

impl DnsProvider for Failing<'_> {
	fn upsert(&self, zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
		self.0.upsert(zone, record)
	}
	fn delete(&self, zone: &str, record: DnsRecord) -> crate::dns::provider::Op<'_> {
		self.0.delete(zone, record)
	}
	fn delete_exact(&self, _zone: &str, _record: DnsRecord) -> crate::dns::provider::Op<'_> {
		Box::pin(async {
			Err::<(), crate::dns::provider::ProviderError>(
				crate::dns::provider::ProviderError::Remote("500".into()),
			)
		})
	}
	fn list(&self, zone: &str) -> crate::dns::provider::ListOp<'_> {
		self.0.list(zone)
	}
}

/// A remote error on the removal of our null SPF stops the run: the entry stays
/// in the ledger, and it is not reported as one to remove by hand.
#[test]
fn a_remote_error_on_a_null_removal_stops_the_run_and_keeps_the_entry() {
	let h = on();
	let zone = Zone::with(vec![a("app.example.org")]);
	run(&h, &zone);
	let theirs = txt("app.example.org", "v=spf1 include:_spf.example.net -all");
	zone.records.lock().unwrap().push(theirs);
	let report = publish(&h, &Failing(&zone), read(&h, &zone, &apex()));
	assert!(report.failure.is_some(), "the run stops");
	assert!(report.manual.is_empty(), "{:?}", report.manual);
	let ledger = store::load(&h.config.data_dir, "example.org").expect("ledger");
	assert!(ledger.owns(&spf_null("app.example.org")), "the entry stays");
}

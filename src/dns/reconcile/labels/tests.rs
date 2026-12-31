//! The label pass: which zones it asks, with what, and when it asks again.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as UrlPath, Query};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;

use super::*;
use crate::dns::provider::{RecordKind, RelabelOp, ScopedSecret, ZoneOp};
use crate::dns::providers::cloudflare::CloudflareProvider;
use crate::dns::reconcile::ledger::{Ledger, LedgerEntry};
use crate::dns::rrset::same_record;
use crate::net::HttpsUrl;

fn marks(pairs: &[(&str, &str)]) -> Marks {
	pairs
		.iter()
		.map(|(zone, version)| (zone.to_string(), version.to_string()))
		.collect()
}

#[test]
fn a_zone_without_the_running_version_is_due() {
	let zones = vec!["example.org".to_string(), "example.net".to_string()];
	let done = marks(&[("example.org", "Epistle v2.0.0")]);
	assert_eq!(
		due(&done, &zones, "Epistle v2.0.0"),
		vec!["example.net".to_string()]
	);
	assert_eq!(due(&Marks::new(), &zones, "Epistle v2.0.0"), zones);
}

#[test]
fn a_zone_marked_for_the_running_version_is_done() {
	let zones = vec!["example.org".to_string()];
	let done = marks(&[("example.org", "Epistle v2.0.0")]);
	assert!(due(&done, &zones, "Epistle v2.0.0").is_empty());
	assert_eq!(
		due(&done, &zones, "Epistle v2.1.0"),
		vec!["example.org".to_string()]
	);
}

#[test]
fn a_zone_with_two_hosted_domains_is_asked_once() {
	let record = |zone: &str| PublishRecord {
		zone: zone.to_string(),
		record: DnsRecord::new(
			"_dmarc.example.org",
			RecordKind::Txt,
			"v=DMARC1; p=none",
			3600,
		),
	};
	let desired = vec![record("example.org"), record("example.org")];
	let ledger = vec!["example.org".to_string()];
	assert_eq!(zones_of(&ledger, &desired), vec!["example.org".to_string()]);
}

#[test]
fn a_zone_named_in_two_cases_is_one_zone() {
	let desired = vec![PublishRecord {
		zone: "Example.org".to_string(),
		record: DnsRecord::new(
			"_dmarc.example.org",
			RecordKind::Txt,
			"v=DMARC1; p=none",
			3600,
		),
	}];
	let ledger = vec!["example.org".to_string()];
	let zones = zones_of(&ledger, &desired);
	assert_eq!(zones.len(), 1);
	assert!(zones[0].eq_ignore_ascii_case("example.org"));
}

/// Records the call of every zone it is asked to relabel; fails the first
/// `failures` calls.
#[derive(Default)]
struct Stub {
	calls: Mutex<Vec<(String, Vec<DnsRecord>)>>,
	failures: Mutex<usize>,
	/// Never answers a relabel when set.
	silent: bool,
	/// Never answers for this zone alone.
	silent_zone: Option<&'static str>,
	/// Does not refresh labels when set.
	unsupported: bool,
	/// The zones held; every name is a zone when empty.
	held: Vec<&'static str>,
	/// Every question about a zone fails when set.
	lost: bool,
	/// Answers that a record changed, this many times.
	changed: Mutex<usize>,
}

impl Stub {
	fn zones(&self) -> Vec<String> {
		let calls = self.calls.lock().expect("calls");
		calls.iter().map(|(zone, _)| zone.clone()).collect()
	}
}

type Op<'a> = Pin<Box<dyn Future<Output = Result<(), ProviderError>> + Send + 'a>>;

impl DnsProvider for Stub {
	fn upsert(&self, _zone: &str, _record: DnsRecord) -> Op<'_> {
		unreachable!("the label pass publishes nothing")
	}

	fn delete(&self, _zone: &str, _record: DnsRecord) -> Op<'_> {
		unreachable!("the label pass removes nothing")
	}

	fn list(
		&self,
		_zone: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<DnsRecord>, ProviderError>> + Send + '_>> {
		unreachable!("the label pass lists through relabel")
	}

	fn has_zone<'a>(&'a self, zone: &'a str) -> ZoneOp<'a> {
		Box::pin(async move {
			if self.lost {
				return Err(ProviderError::Remote("no zone".into()));
			}
			Ok(self.held.is_empty() || self.held.contains(&zone))
		})
	}

	fn relabel<'a>(&'a self, zone: &'a str, owned: &'a [DnsRecord]) -> RelabelOp<'a> {
		Box::pin(async move {
			self.calls
				.lock()
				.expect("calls")
				.push((zone.to_string(), owned.to_vec()));
			if self.silent || self.silent_zone == Some(zone) {
				std::future::pending::<()>().await;
			}
			if self.unsupported {
				return Err(ProviderError::Unsupported);
			}
			let mut changed = self.changed.lock().expect("changed");
			if *changed > 0 {
				*changed -= 1;
				return Err(ProviderError::Remote(RECORD_CHANGED.into()));
			}
			let mut failures = self.failures.lock().expect("failures");
			if *failures > 0 {
				*failures -= 1;
				return Err(ProviderError::Remote("refused".into()));
			}
			Ok(0)
		})
	}
}

fn config(dir: &Path, domains: &str) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {dir:?}\ndomains = [{domains}]\n\
		 [dns]\nprovider = 'cloudflare'\nzone = 'example.org'\ntoken = 'inline-token'\n"
	))
	.expect("config")
}

const WAIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn each_zone_is_asked_once_and_not_again_when_it_ended_well() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'example.org', 'example.net'");
	let stub = Stub::default();
	run(&config, &stub, WAIT).await;
	let first = stub.zones();
	let once: BTreeSet<&String> = first.iter().collect();
	assert_eq!(first.len(), once.len());
	assert!(first.contains(&"example.org".to_string()));
	assert!(first.contains(&"example.net".to_string()));
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), first);
}

#[tokio::test]
async fn a_zone_that_failed_is_asked_again_at_the_next_run() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'example.org'");
	let stub = Stub {
		failures: Mutex::new(1),
		..Stub::default()
	};
	run(&config, &stub, WAIT).await;
	let zones = stub.zones();
	assert!(!load_marks(dir.path()).contains_key(&zones[0]));
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones()[zones.len()..], zones[..1]);
	assert_eq!(
		load_marks(dir.path()).get(&zones[0]),
		Some(&record_description())
	);
	let asked = stub.zones().len();
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones().len(), asked);
}

#[tokio::test]
async fn a_provider_that_does_not_refresh_labels_is_asked_once() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'example.org'");
	let stub = Stub {
		unsupported: true,
		..Stub::default()
	};
	run(&config, &stub, WAIT).await;
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), vec!["example.org".to_string()]);
	assert_eq!(
		load_marks(dir.path()).get("example.org"),
		Some(&record_description())
	);
}

#[tokio::test]
async fn a_relabel_that_never_answers_ends_at_the_timeout_and_is_asked_again() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'silent-hold.test'");
	let stub = Stub {
		silent: true,
		..Stub::default()
	};
	let started = std::time::Instant::now();
	run(&config, &stub, Duration::from_millis(50)).await;
	assert!(started.elapsed() < WAIT);
	assert_eq!(stub.zones(), vec!["silent-hold.test".to_string()]);
	assert!(!load_marks(dir.path()).contains_key("silent-hold.test"));
	run(&config, &stub, Duration::from_millis(50)).await;
	assert_eq!(stub.zones().len(), 2);
	assert!(!load_marks(dir.path()).contains_key("silent-hold.test"));
}

#[tokio::test]
async fn another_providers_mx_and_spf_are_not_owned() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'example.org'");
	let stub = Stub::default();
	run(&config, &stub, WAIT).await;
	let calls = stub.calls.lock().expect("calls");
	let owned: Vec<&DnsRecord> = calls.iter().flat_map(|(_, owned)| owned).collect();
	let theirs = [
		DnsRecord::new("example.org", RecordKind::Mx, "10 mx.other.test", 3600),
		DnsRecord::new(
			"example.org",
			RecordKind::Txt,
			"v=spf1 include:other.test -all",
			3600,
		),
	];
	for record in &theirs {
		assert!(owned.iter().any(|o| o.kind == record.kind));
		assert!(!owned.iter().any(|o| same_record(o, record)));
	}
}

#[test]
fn the_marker_is_not_listed_as_a_zone() {
	let dir = tempfile::tempdir().expect("directory");
	store_marks(dir.path(), &marks(&[("example.org", "Epistle v2.0.0")])).expect("stored");
	assert!(marks_path(dir.path()).is_file());
	assert!(store::zones(dir.path()).expect("zones").is_empty());
}

#[test]
fn a_corrupt_marker_counts_as_empty() {
	let dir = tempfile::tempdir().expect("directory");
	store_marks(dir.path(), &marks(&[("example.org", "Epistle v2.0.0")])).expect("stored");
	std::fs::write(marks_path(dir.path()), "{ not json").expect("written");
	assert!(load_marks(dir.path()).is_empty());
}

#[tokio::test]
async fn nothing_is_relabelled_when_the_configuration_cannot_be_computed() {
	let dir = tempfile::tempdir().expect("directory");
	let missing = dir.path().join("missing.pem");
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['example.org']\n\
		 [dkim]\nselector = 's1'\nkey_file = {missing:?}\n\
		 [[dkim.domain]]\nname = 'example.org'\nselector = 's2'\nkey_file = {missing:?}\n",
		dir.path()
	))
	.expect("config");
	assert!(crate::dns::desired::from_config(&config).is_err());
	let stub = Stub::default();
	run(&config, &stub, WAIT).await;
	assert!(stub.zones().is_empty());
}

#[tokio::test]
async fn nothing_is_relabelled_when_the_desired_set_is_incomplete() {
	let dir = tempfile::tempdir().expect("directory");
	let cert = dir.path().join("cert.pem");
	std::fs::write(&cert, "not a certificate").expect("cert file");
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['example.org']\n\
		 [tls]\ncert_file = {cert:?}\nkey_file = {:?}\n",
		dir.path(),
		dir.path().join("key.pem")
	))
	.expect("config");
	let stub = Stub::default();
	run(&config, &stub, WAIT).await;
	assert!(stub.zones().is_empty());
}

#[tokio::test]
async fn a_zone_that_does_not_answer_does_not_stop_the_others() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'silent-a.test', 'silent-b.test'");
	let stub = Stub {
		silent_zone: Some("silent-a.test"),
		..Stub::default()
	};
	run(&config, &stub, Duration::from_millis(50)).await;
	let marks = load_marks(dir.path());
	assert!(marks.contains_key("silent-b.test"));
	assert!(!marks.contains_key("silent-a.test"));
}

#[tokio::test]
async fn a_zone_that_failed_does_not_stop_the_others() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'example.org', 'example.net'");
	let stub = Stub {
		failures: Mutex::new(1),
		..Stub::default()
	};
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), vec!["example.net", "example.org"]);
	assert!(load_marks(dir.path()).contains_key("example.org"));
}

#[tokio::test]
async fn a_zone_is_refreshed_under_its_lock() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'labels-held.test'");
	let stub = Stub::default();
	let held = crate::dns::zone_lock::lock("labels-held.test").await;
	let waiting = tokio::time::timeout(Duration::from_millis(100), run(&config, &stub, WAIT)).await;
	assert!(waiting.is_err());
	assert!(stub.zones().is_empty());
	drop(held);
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), vec!["labels-held.test"]);
}

#[tokio::test]
async fn hosted_names_of_one_zone_are_one_call_with_all_their_records() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'a.example.org', 'b.example.org'");
	let mut ledger = Ledger::new("example.org");
	ledger.entries.push(LedgerEntry {
		record: DnsRecord::new("old.example.org", RecordKind::Txt, "published", 3600),
		identity: None,
		release: "2.0.0".to_string(),
		at: 0,
	});
	store::store(dir.path(), &ledger).expect("stored");
	let stub = Stub {
		held: vec!["example.org"],
		..Stub::default()
	};
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), vec!["example.org"]);
	let calls = stub.calls.lock().expect("calls");
	let names: Vec<&str> = calls[0].1.iter().map(|r| r.name.as_str()).collect();
	for wanted in ["old.example.org", "a.example.org", "b.example.org"] {
		assert!(names.contains(&wanted), "{wanted} in {names:?}");
	}
	let marks = load_marks(dir.path());
	assert_eq!(marks.keys().collect::<Vec<_>>(), vec!["example.org"]);
}

#[tokio::test]
async fn a_zone_with_a_record_that_changed_is_asked_again() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'example.org'");
	let stub = Stub {
		changed: Mutex::new(1),
		..Stub::default()
	};
	run(&config, &stub, WAIT).await;
	assert!(!load_marks(dir.path()).contains_key("example.org"));
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), vec!["example.org", "example.org"]);
	assert!(load_marks(dir.path()).contains_key("example.org"));
}

#[tokio::test]
async fn a_zone_whose_lock_is_held_is_passed_over() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'labels-blocked.test', 'labels-free.test'");
	let stub = Stub::default();
	let _held = crate::dns::zone_lock::lock("labels-blocked.test").await;
	let wait = Duration::from_millis(50);
	tokio::time::timeout(WAIT, run(&config, &stub, wait))
		.await
		.expect("the pass ends");
	assert!(!stub.zones().contains(&"labels-blocked.test".to_string()));
	let marks = load_marks(dir.path());
	assert!(marks.contains_key("labels-free.test"));
	assert!(!marks.contains_key("labels-blocked.test"));
}

#[tokio::test]
async fn a_name_with_no_zone_found_keeps_the_ledgers_zone_due() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "'a.example.org'");
	store::store(dir.path(), &Ledger::new("example.org")).expect("stored");
	let stub = Stub {
		lost: true,
		..Stub::default()
	};
	run(&config, &stub, WAIT).await;
	assert_eq!(stub.zones(), vec!["example.org"]);
	assert!(!load_marks(dir.path()).contains_key("example.org"));
}

/// A Cloudflare API holding the labelled records `ids` of `zone`.
#[derive(Default)]
struct Panel {
	/// The comment of each record, by id.
	comments: BTreeMap<String, String>,
	/// The ids whose comment was written.
	written: Vec<String>,
	/// The reads of one record by its id.
	reads: usize,
	/// The id whose next PATCH is answered 429.
	refuse: Option<&'static str>,
	/// Every read by id finds another value.
	changing: bool,
}

impl Panel {
	fn record(&self, zone: &str, id: &str, value: usize) -> serde_json::Value {
		serde_json::json!({
			"id": id, "type": "TXT", "name": format!("{id}.{zone}"),
			"content": format!("value {value}"), "ttl": 3600, "comment": self.comments[id],
		})
	}
}

async fn panel(
	zone: &'static str,
	ids: &[&str],
	refuse: Option<&'static str>,
	changing: bool,
) -> (CloudflareProvider, Arc<Mutex<Panel>>) {
	let old = |id: &&str| (id.to_string(), "Epistle v0.0.1".to_string());
	let state = Arc::new(Mutex::new(Panel {
		comments: ids.iter().map(old).collect(),
		refuse,
		changing,
		..Panel::default()
	}));
	let (listing, reading, writing) = (state.clone(), state.clone(), state.clone());
	let zones = get(
		move |Query(query): Query<BTreeMap<String, String>>| async move {
			let held = query.get("name").is_none_or(|name| name == zone);
			let result = if held {
				vec![serde_json::json!({ "id": "z" })]
			} else {
				vec![]
			};
			axum::Json(serde_json::json!({ "success": true, "result": result }))
		},
	);
	let records = get(move || async move {
		let panel = listing.lock().expect("panel");
		let ids = panel.comments.keys();
		let result: Vec<_> = ids.map(|id| panel.record(zone, id, 0)).collect();
		axum::Json(serde_json::json!({ "success": true, "result": result }))
	});
	let one = get(
		move |UrlPath((_, id)): UrlPath<(String, String)>| async move {
			let mut panel = reading.lock().expect("panel");
			panel.reads += 1;
			let value = if panel.changing { panel.reads } else { 0 };
			let result = panel.record(zone, &id, value);
			axum::Json(serde_json::json!({ "success": true, "result": result }))
		},
	)
	.patch(
		move |UrlPath((_, id)): UrlPath<(String, String)>| async move {
			let mut panel = writing.lock().expect("panel");
			if panel.refuse == Some(id.as_str()) {
				panel.refuse = None;
				return StatusCode::TOO_MANY_REQUESTS.into_response();
			}
			panel.comments.insert(id.clone(), record_description());
			panel.written.push(id);
			axum::Json(serde_json::json!({ "success": true })).into_response()
		},
	);
	let app = axum::Router::new()
		.route("/zones", zones)
		.route("/zones/{zone}/dns_records", records)
		.route("/zones/{zone}/dns_records/{id}", one);
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let base = format!("http://{}", listener.local_addr().expect("address"));
	tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	});
	let provider = CloudflareProvider::new(ScopedSecret::new(zone, "tok"))
		.with_base(HttpsUrl::loopback_http(&base).expect("loopback"));
	(provider, state)
}

#[tokio::test]
async fn a_write_refused_after_others_leaves_the_zone_due() {
	let dir = tempfile::tempdir().expect("directory");
	let zone = "refused-patch.test";
	let config = config(dir.path(), "'refused-patch.test'");
	let (provider, state) = panel(zone, &["a", "b"], Some("b"), false).await;
	run(&config, &provider, WAIT).await;
	assert_eq!(state.lock().expect("panel").written, vec!["a"]);
	assert!(!load_marks(dir.path()).contains_key(zone));
	run(&config, &provider, WAIT).await;
	assert_eq!(state.lock().expect("panel").written, vec!["a", "b"]);
	assert!(load_marks(dir.path()).contains_key(zone));
}

#[tokio::test]
async fn a_record_that_changes_at_every_run_is_never_written() {
	let dir = tempfile::tempdir().expect("directory");
	let zone = "ever-changing.test";
	let config = config(dir.path(), "'ever-changing.test'");
	let (provider, state) = panel(zone, &["a"], None, true).await;
	run(&config, &provider, WAIT).await;
	run(&config, &provider, WAIT).await;
	let panel = state.lock().expect("panel");
	assert_eq!(panel.reads, 2);
	assert!(panel.written.is_empty());
	assert!(!load_marks(dir.path()).contains_key(zone));
}

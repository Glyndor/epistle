//! What the routes answer: the records of the configuration, and the checks
//! the resolver's answers give.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use axum::http::StatusCode;

use super::fixture::*;
use crate::dns::provider::RecordKind;
use crate::spf::{DnsFailure, DnsLookup};

type Lookup<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

fn kinds(body: &serde_json::Value) -> Vec<(String, String)> {
	body["records"]
		.as_array()
		.expect("records")
		.iter()
		.map(|row| {
			(
				row["type"].as_str().unwrap().to_string(),
				row["name"].as_str().unwrap().to_string(),
			)
		})
		.collect()
}

#[tokio::test]
async fn the_groups_the_configuration_skips_are_counted_for_the_reach_of_the_key() {
	let world = world_with(
		"[dns_publish]\nskip = ['mta-sts']\n",
		Arc::new(Recording::default()),
	);
	let (_, all) = get(&world, "/api/v1/dns/records", READER).await;
	let (_, own) = get(&world, "/api/v1/dns/records", CONFINED).await;
	assert_eq!(
		all["skipped"],
		serde_json::json!([{"group": "mta-sts", "records": 6}])
	);
	assert_eq!(
		own["skipped"],
		serde_json::json!([{"group": "mta-sts", "records": 2}])
	);
	assert!(
		!kinds(&all)
			.iter()
			.any(|(_, name)| name.starts_with("_mta-sts.")),
		"a skipped group is not in the list"
	);
}

/// An input the server cannot read makes the list incomplete, and the answer
/// says so without naming the file.
#[tokio::test]
async fn an_unreadable_key_makes_the_list_incomplete_without_naming_the_file() {
	let world = world_with(
		"[dkim]\nselector = 'ed1'\nkey_file = '/nonexistent/dir/dkim-secret-name.pem'\n",
		Arc::new(Recording::default()),
	);
	let (status, body) = get(&world, "/api/v1/dns/records", READER).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["complete"], false);
	assert!(!body.to_string().contains("dkim-secret-name"), "{body}");
	assert!(!body.to_string().contains("/nonexistent"), "{body}");
	let (_, ordinary) = get(
		&world_with("", Arc::new(Recording::default())),
		"/api/v1/dns/records",
		READER,
	)
	.await;
	assert_eq!(ordinary["complete"], true);
}

/// A key the server cannot read is not an error of the check, and the answer
/// does not name the file or its folder.
#[tokio::test]
async fn a_check_with_an_unreadable_key_does_not_name_the_file() {
	let world = world_with(
		"[dkim]\nselector = 'ed1'\nkey_file = '/nonexistent/dir/dkim-secret-name.pem'\n",
		Arc::new(Recording::default()),
	);
	let (status, body) = get(&world, "/api/v1/dns/verify", READER).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["ok"], false);
	assert!(!body.to_string().contains("dkim-secret-name"), "{body}");
	assert!(!body.to_string().contains("/nonexistent"), "{body}");
}

/// With nothing published, the checks find records missing: the route reports
/// drift as an answer, not as an error.
#[tokio::test]
async fn drift_is_a_normal_answer() {
	let dns = Arc::new(Recording::default());
	let world = world_with("", dns.clone());
	let (status, body) = get(&world, "/api/v1/dns/verify", READER).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["ok"], false);
	let names: Vec<&str> = body["groups"]
		.as_array()
		.unwrap()
		.iter()
		.map(|group| group["name"].as_str().unwrap())
		.collect();
	assert_eq!(names, [HOST, "a.example", "b.example", "c.example"]);
	assert!(dns.names().iter().any(|name| name == "b.example"));
}

/// A confined key's check covers its own domains and asks the resolver
/// nothing about the mail host or the other tenants.
#[tokio::test]
async fn a_confined_check_looks_up_only_its_own_names() {
	let dns = Arc::new(Recording::default());
	let world = world_with("", dns.clone());
	let (status, body) = get(&world, "/api/v1/dns/verify", CONFINED).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let groups = body["groups"].as_array().unwrap();
	assert_eq!(groups.len(), 1, "{body}");
	assert_eq!(groups[0]["name"], "a.example");
	let asked = dns.names();
	assert!(!asked.is_empty());
	for name in &asked {
		assert!(
			name.ends_with("a.example") && name != HOST,
			"the resolver was asked about {name}"
		);
	}
}

/// Naming a domain checks that domain alone, and not the mail host.
#[tokio::test]
async fn naming_a_domain_checks_that_domain_alone() {
	let dns = Arc::new(Recording::default());
	let world = world_with("", dns.clone());
	let (status, body) = get(&world, "/api/v1/dns/verify?domain=c.example", token()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["groups"].as_array().unwrap().len(), 1);
	assert!(dns.names().iter().all(|name| name.ends_with("c.example")));
}

/// The route compares the published DKIM key with the one that signs.
#[tokio::test]
async fn a_published_key_that_does_not_sign_is_reported_by_the_route() {
	let dir = tempfile::tempdir().expect("directory");
	let (pem, _) = crate::dkim::generate_key().expect("key");
	let (_, stale) = crate::dkim::generate_key().expect("key");
	let key = dir.path().join("dkim.pem");
	std::fs::write(&key, pem).expect("write key");
	let dns = Arc::new(Recording {
		txt: [("ed1._domainkey.a.example".to_string(), vec![stale])].into(),
		..Default::default()
	});
	let world = world_with(
		&format!("[dkim]\nselector = 'ed1'\nkey_file = {key:?}\n"),
		dns,
	);
	let (status, body) = get(&world, "/api/v1/dns/verify?domain=a.example", READER).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let check = body["groups"][0]["checks"]
		.as_array()
		.expect("checks")
		.iter()
		.find(|check| check["kind"] == "DKIM ed1")
		.expect("DKIM");
	assert_eq!(check["status"], "missing", "{check}");
}

/// Evaluating an SPF record asks for the names it holds, which the tenant
/// chooses: for a confined key the record is only looked for.
#[tokio::test]
async fn a_confined_check_does_not_follow_the_spf_record() {
	for record in ["v=spf1 mx -all", "v=spf1 include:internal.corp -all"] {
		let dns = Arc::new(Recording {
			txt: [("a.example".to_string(), vec![record.to_string()])].into(),
			..Default::default()
		});
		let world = world_with("", dns.clone());
		let (status, body) = get(&world, "/api/v1/dns/verify", CONFINED).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		let group = &body["groups"][0];
		let check = group["checks"]
			.as_array()
			.expect("checks")
			.iter()
			.find(|check| check["kind"] == "SPF")
			.expect("SPF");
		assert_eq!(check["status"], "error", "{record}: {check}");
		let detail = check["detail"].as_str().expect("detail");
		assert!(detail.contains("not evaluated for this key"), "{detail}");
		for name in dns.names() {
			assert!(
				(name == "a.example" || name.ends_with(".a.example")) && name != HOST,
				"{record}: the resolver was asked about {name}"
			);
		}
	}
}

/// A resolver where `autoconfig.a.example` has an address and no CNAME.
struct Flattened(Arc<Recording>);

impl DnsLookup for Flattened {
	fn txt(&self, name: &str) -> Lookup<'_, Vec<String>> {
		self.0.txt(name)
	}
	fn mx(&self, name: &str) -> Lookup<'_, Vec<String>> {
		self.0.mx(name)
	}
	fn ptr(&self, ip: IpAddr) -> Lookup<'_, Vec<String>> {
		self.0.ptr(ip)
	}
	fn addresses(&self, name: &str) -> Lookup<'_, Vec<IpAddr>> {
		let asked = self.0.addresses(name);
		if name != "autoconfig.a.example" {
			return asked;
		}
		Box::pin(async { Ok(vec![IpAddr::from([192, 0, 2, 10])]) })
	}
	fn values(&self, name: &str, _: &RecordKind) -> Lookup<'_, Vec<String>> {
		self.0.asked.lock().expect("asked").push(name.to_string());
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// The CNAME target is the mail host: for a confined key it is not resolved
/// to compare an address found in place of the CNAME.
#[tokio::test]
async fn a_confined_check_does_not_resolve_a_cname_target() {
	let dns = Arc::new(Recording::default());
	let mut world = world_with("[[listeners]]\nkind = 'autoconfig'\n", dns.clone());
	world.state = world
		.state
		.with_dns_lookup(Arc::new(Flattened(dns.clone())));
	let (status, body) = get(&world, "/api/v1/dns/verify", CONFINED).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(
		body.to_string()
			.contains("not a CNAME; not compared for this key"),
		"{body}"
	);
	let asked = dns.names();
	assert!(asked.iter().any(|name| name == "autoconfig.a.example"));
	for name in &asked {
		assert!(
			(name == "a.example" || name.ends_with(".a.example")) && name != HOST,
			"the resolver was asked about {name}"
		);
	}
}

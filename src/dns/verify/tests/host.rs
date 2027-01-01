//! The mail hostname's findings: one record type each, judged on the answers
//! they list.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::zone::{Zone, config};
use crate::dns::Status;
use crate::dns::verify::{HostPlan, Report, check_host_plan};
use crate::spf::{DnsFailure, DnsLookup};

const HOST: &str = "mail.example.org";

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

/// Answers the first address lookup and the first reverse lookup, then fails.
#[derive(Default)]
struct Once {
	addresses: AtomicUsize,
	ptr: AtomicUsize,
}

fn first<T: Send + 'static>(calls: &AtomicUsize, value: T) -> Answer<'_, T> {
	let result = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
		Ok(value)
	} else {
		Err(DnsFailure::Temporary)
	};
	Box::pin(async move { result })
}

impl DnsLookup for Once {
	fn txt(&self, _name: &str) -> Answer<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn mx(&self, _name: &str) -> Answer<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, _name: &str) -> Answer<'_, Vec<IpAddr>> {
		first(&self.addresses, vec![IpAddr::from([192, 0, 2, 1])])
	}
	fn ptr(&self, _ip: IpAddr) -> Answer<'_, Vec<String>> {
		first(&self.ptr, vec![HOST.to_string()])
	}
}

async fn host_report(configured: bool, dns: &dyn DnsLookup) -> Report {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let ipv4 = configured.then(|| std::net::Ipv4Addr::new(192, 0, 2, 1));
	check_host_plan(&HostPlan::of(&config, HOST, ipv4, None), dns).await
}

/// The record type, outcome and answers of each address finding.
fn addresses(report: &Report) -> Vec<(&str, Status, Option<Vec<String>>)> {
	report
		.checks
		.iter()
		.filter(|finding| ["A", "AAAA", "A/AAAA"].contains(&finding.check.kind.as_str()))
		.map(|finding| {
			assert!(finding.required, "{finding:?}");
			(
				finding.record_type.as_str(),
				finding.check.status.clone(),
				finding.found.clone(),
			)
		})
		.collect()
}

#[tokio::test]
async fn the_answers_listed_are_the_ones_judged() {
	let dns = Once::default();
	let report = host_report(true, &dns).await;
	assert_eq!(
		addresses(&report),
		[("A", Status::Ok, Some(vec!["192.0.2.1".to_string()]))]
	);
	let ptr = report
		.checks
		.iter()
		.find(|finding| finding.record_type == "PTR")
		.expect("PTR");
	// The forward confirmation is the second address lookup, which fails.
	assert_eq!(ptr.check.status, Status::LookupError);
	assert_eq!(ptr.found, Some(vec![HOST.to_string()]));
	assert_eq!(dns.addresses.load(Ordering::SeqCst), 2);
	assert_eq!(dns.ptr.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn each_address_family_has_a_finding_of_its_record_type() {
	let mut zone = Zone::default();
	let v4 = "192.0.2.1".to_string();
	let v6 = "2001:db8::1".to_string();
	zone.addresses.insert(
		HOST.to_string(),
		vec![v4.parse().expect("v4"), v6.parse().expect("v6")],
	);
	assert_eq!(
		addresses(&host_report(false, &zone).await),
		[
			("A", Status::Ok, Some(vec![v4.clone()])),
			("AAAA", Status::Ok, Some(vec![v6])),
		]
	);

	zone.addresses
		.insert(HOST.to_string(), vec![v4.parse().expect("v4")]);
	assert_eq!(
		addresses(&host_report(false, &zone).await),
		[("A", Status::Ok, Some(vec![v4]))]
	);

	assert_eq!(
		addresses(&host_report(false, &Zone::default()).await),
		[
			("A", Status::Missing, Some(Vec::new())),
			("AAAA", Status::Missing, Some(Vec::new())),
		]
	);

	zone.fail = true;
	assert_eq!(
		addresses(&host_report(false, &zone).await),
		[
			("A", Status::LookupError, None),
			("AAAA", Status::LookupError, None),
		]
	);
}

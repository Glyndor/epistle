//! A subdomain that publishes no DMARC record of its own is reported to the
//! record of its organisational domain, the record the policy came from.

use super::base::{build_sender, dns_with_dmarc, sample_record};
use super::*;
use crate::smtp::sink::MemorySink;

#[tokio::test]
async fn a_subdomain_without_a_record_is_reported_to_its_organisational_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("news.example.org"));

	let dns = dns_with_dmarc("example.org", "reject");
	let sink = MemorySink::new();
	let sender = build_sender(dir.path(), &dns, &sink);
	flush_pending(&sender, "20240102").await;

	let messages = sink.messages();
	assert_eq!(messages.len(), 1, "one report to the rua of example.org");
	assert_eq!(messages[0].recipients, ["dmarc@example.org"]);
}

#[tokio::test]
async fn a_subdomain_with_two_records_is_reported_to_its_organisational_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("news.example.org"));

	let mut dns = dns_with_dmarc("example.org", "reject");
	dns.txt.insert(
		"_dmarc.news.example.org".to_string(),
		vec![
			"v=DMARC1; p=none".to_string(),
			"v=DMARC1; p=reject".to_string(),
		],
	);
	let sink = MemorySink::new();
	let sender = build_sender(dir.path(), &dns, &sink);
	flush_pending(&sender, "20240102").await;

	let messages = sink.messages();
	assert_eq!(
		messages.len(),
		1,
		"two records on the subdomain mean none applies, so the organisational record does"
	);
	assert_eq!(messages[0].recipients, ["dmarc@example.org"]);
}

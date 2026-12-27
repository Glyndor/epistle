//! `<policy_evaluated>` states whether an identifier aligned with the From
//! domain, not whether it passed: an unaligned pass is reported as a failure.
//! `<auth_results>` lists every DKIM signature the record checked.

use super::*;

fn record(
	spf_aligned: bool,
	dkim_aligned: bool,
	dkim_results: Vec<SignatureResult>,
) -> DeliveryRecord {
	DeliveryRecord {
		timestamp: 1_700_000_000,
		source_ip: "192.0.2.1".to_string(),
		envelope_from: "attacker.example".to_string(),
		header_from: "victim.example".to_string(),
		spf: "pass".to_string(),
		dkim: "pass".to_string(),
		dkim_domain: "attacker.example".to_string(),
		dmarc: "fail".to_string(),
		disposition: "none".to_string(),
		policy_domain: "victim.example".to_string(),
		published_policy: "none".to_string(),
		published_subdomain_policy: "none".to_string(),
		pct: 100,
		spf_aligned: Some(spf_aligned),
		dkim_aligned: Some(dkim_aligned),
		dkim_results,
	}
}

fn signature(result: &str, domain: &str) -> SignatureResult {
	SignatureResult {
		result: result.to_string(),
		domain: domain.to_string(),
	}
}

#[test]
fn an_unaligned_pass_is_reported_as_a_failed_evaluation() {
	let xml = generate_xml(
		"Org",
		"e@o.example",
		"r",
		0,
		86400,
		"victim.example",
		&[record(false, false, Vec::new())],
	);
	assert!(
		xml.contains("        <dkim>fail</dkim>\n        <spf>fail</spf>\n"),
		"{xml}"
	);
}

#[test]
fn an_aligned_pass_is_reported_as_a_pass() {
	let xml = generate_xml(
		"Org",
		"e@o.example",
		"r",
		0,
		86400,
		"victim.example",
		&[record(true, true, Vec::new())],
	);
	assert!(
		xml.contains("        <dkim>pass</dkim>\n        <spf>pass</spf>\n"),
		"{xml}"
	);
}

/// A journal line written before the alignment flags existed still reads, and
/// the flags it lacks are unknown rather than false.
#[test]
fn a_journal_line_without_alignment_flags_still_reads() {
	let line = r#"{"timestamp":1700000000,"source_ip":"192.0.2.1","envelope_from":"a.example","header_from":"victim.example","spf":"pass","dkim":"pass","dkim_domain":"a.example","dmarc":"pass","disposition":"none","policy_domain":"victim.example","published_policy":"none","published_subdomain_policy":"none","pct":100}"#;
	let read: DeliveryRecord = serde_json::from_str(line).expect("an old journal line");
	assert_eq!(read.spf_aligned, None);
	assert_eq!(read.dkim_aligned, None);
	assert!(read.dkim_results.is_empty());
}

/// A record written before the alignment flags existed states the keyword of
/// each identifier, as the report always did.
#[test]
fn a_record_without_alignment_flags_keeps_its_keyword_result() {
	let mut old = record(false, false, Vec::new());
	old.spf_aligned = None;
	old.dkim_aligned = None;
	let xml = generate_xml(
		"Org",
		"e@o.example",
		"r",
		0,
		86400,
		"victim.example",
		&[old],
	);
	assert!(
		xml.contains("        <dkim>pass</dkim>\n        <spf>pass</spf>\n"),
		"{xml}"
	);
}

#[test]
fn every_signature_is_listed_in_auth_results() {
	let signatures = vec![
		signature("fail", "relay.example"),
		signature("pass", "victim.example"),
	];
	let xml = generate_xml(
		"Org",
		"e@o.example",
		"r",
		0,
		86400,
		"victim.example",
		&[record(false, true, signatures)],
	);
	assert_eq!(xml.matches("      <dkim>\n").count(), 2, "{xml}");
	assert!(xml.contains("<domain>relay.example</domain>"), "{xml}");
	assert!(xml.contains("<domain>victim.example</domain>"), "{xml}");
}

#[test]
fn a_row_lists_the_signatures_of_every_record_it_counts() {
	let records = [
		record(true, true, vec![signature("pass", "a.example")]),
		record(true, true, vec![signature("pass", "b.example")]),
	];
	let xml = generate_xml(
		"Org",
		"e@o.example",
		"r",
		0,
		86400,
		"victim.example",
		&records,
	);
	assert_eq!(xml.matches("<row>").count(), 1, "{xml}");
	assert!(xml.contains("<count>2</count>"), "{xml}");
	assert_eq!(xml.matches("      <dkim>\n").count(), 2, "{xml}");
	assert!(xml.contains("<domain>a.example</domain>"), "{xml}");
	assert!(xml.contains("<domain>b.example</domain>"), "{xml}");
}

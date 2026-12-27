//! The XML stays inside the enumerations and shapes of RFC 7489 appendix C,
//! so a schema-validating receiver does not refuse the report.

use super::*;

pub(super) fn record() -> DeliveryRecord {
	DeliveryRecord {
		timestamp: 1_700_000_000,
		source_ip: "192.0.2.1".to_string(),
		envelope_from: "example.org".to_string(),
		header_from: "example.org".to_string(),
		spf: "pass".to_string(),
		dkim: "pass".to_string(),
		dkim_domain: "example.org".to_string(),
		dmarc: "pass".to_string(),
		disposition: "none".to_string(),
		policy_domain: "example.org".to_string(),
		published_policy: "none".to_string(),
		published_subdomain_policy: "none".to_string(),
		pct: 100,
		spf_aligned: Some(false),
		dkim_aligned: Some(false),
		dkim_results: Vec::new(),
	}
}

pub(super) fn xml(records: &[DeliveryRecord]) -> String {
	generate_xml("Org", "e@o.example", "r", 0, 86400, "example.org", records)
}

#[test]
fn unsigned_message_has_no_empty_or_foreign_dkim_value() {
	let xml = xml(&[DeliveryRecord {
		dkim: "none".to_string(),
		dkim_domain: String::new(),
		..record()
	}]);
	assert!(
		xml.contains(
			"<policy_evaluated>\n        <disposition>none</disposition>\n        <dkim>fail</dkim>"
		),
		"{xml}"
	);
	assert!(!xml.contains("<dkim></dkim>"), "{xml}");
	assert!(!xml.contains("<dkim>none</dkim>"), "{xml}");
}

#[test]
fn empty_dkim_keyword_is_fail_in_policy_evaluated() {
	let xml = xml(&[DeliveryRecord {
		dkim: String::new(),
		dkim_domain: String::new(),
		..record()
	}]);
	assert!(xml.contains("<dkim>fail</dkim>"), "{xml}");
	assert!(!xml.contains("<dkim></dkim>"), "{xml}");
}

#[test]
fn spf_softfail_is_fail_when_evaluated_and_kept_in_auth_results() {
	let xml = xml(&[DeliveryRecord {
		spf: "softfail".to_string(),
		..record()
	}]);
	assert!(xml.contains("<spf>fail</spf>"), "{xml}");
	assert!(xml.contains("<result>softfail</result>"), "{xml}");
}

#[test]
fn unknown_results_become_none_in_auth_results() {
	let xml = xml(&[DeliveryRecord {
		spf: "bogus".to_string(),
		dkim: "weird".to_string(),
		..record()
	}]);
	assert!(xml.contains("<result>none</result>"), "{xml}");
	assert!(!xml.contains("bogus"), "{xml}");
	assert!(!xml.contains("weird"), "{xml}");
}

#[test]
fn spf_carries_scope() {
	let xml = xml(&[record()]);
	assert!(
		xml.contains(
			"<domain>example.org</domain>\n        <scope>mfrom</scope>\n        <result>pass</result>"
		),
		"{xml}"
	);
}

#[test]
fn disposition_outside_the_enumeration_is_none() {
	let xml = xml(&[DeliveryRecord {
		disposition: "dropped".to_string(),
		..record()
	}]);
	assert!(xml.contains("<disposition>none</disposition>"), "{xml}");
	assert!(!xml.contains("dropped"), "{xml}");
}

#[test]
fn quarantine_disposition_is_kept() {
	let xml = xml(&[DeliveryRecord {
		disposition: "quarantine".to_string(),
		..record()
	}]);
	assert!(
		xml.contains("<disposition>quarantine</disposition>"),
		"{xml}"
	);
}

#[test]
fn published_policy_outside_the_enumeration_is_none() {
	let xml = xml(&[DeliveryRecord {
		published_policy: "Strict".to_string(),
		published_subdomain_policy: "reject".to_string(),
		..record()
	}]);
	assert!(xml.contains("<p>none</p>"), "{xml}");
	assert!(xml.contains("<sp>reject</sp>"), "{xml}");
}

#[test]
fn pct_above_100_is_capped() {
	let xml = xml(&[DeliveryRecord {
		pct: 250,
		published_policy: "reject".to_string(),
		..record()
	}]);
	assert!(xml.contains("<pct>100</pct>"), "{xml}");
}

#[test]
fn report_without_records_keeps_policy_and_metadata() {
	let xml = xml(&[]);
	assert!(xml.contains("<p>none</p>"), "{xml}");
	assert!(xml.contains("<pct>100</pct>"), "{xml}");
	assert!(xml.contains("<date_range>"), "{xml}");
	assert!(!xml.contains("<record>"), "{xml}");
}

#[test]
fn control_characters_are_dropped_from_text() {
	assert_eq!(xml_escape("a\u{0}b\u{1b}c\u{FFFE}d\te"), "abcd\te");
	let xml = generate_xml(
		"Or\u{0}g",
		"e@o.example",
		"r\u{8}1",
		0,
		1,
		"example.org",
		&[],
	);
	assert!(xml.contains("<org_name>Org</org_name>"), "{xml}");
	assert!(xml.contains("<report_id>r1</report_id>"), "{xml}");
}

#[test]
fn text_fields_are_escaped() {
	let xml = generate_xml("A&B <x>", "e@o.example", "r", 0, 1, "example.org", &[]);
	assert!(
		xml.contains("<org_name>A&amp;B &lt;x&gt;</org_name>"),
		"{xml}"
	);
}

#[test]
fn elements_follow_the_schema_order() {
	let xml = xml(&[record()]);
	let at = |needle: &str| {
		xml.find(needle)
			.unwrap_or_else(|| panic!("{needle} in {xml}"))
	};
	assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<feedback>\n  <version>1.0</version>\n  <report_metadata>\n"), "{xml}");
	assert!(at("<version>") < at("<report_metadata>"), "{xml}");
	assert!(at("<report_metadata>") < at("<policy_published>"), "{xml}");
	assert!(at("<pct>") < at("<fo>0</fo>"), "{xml}");
	assert!(at("<fo>0</fo>") < at("</policy_published>"), "{xml}");
	assert!(at("</policy_published>") < at("<record>"), "{xml}");
}

//! Each record type as right, missing, wrong, not checkable and skipped,
//! under each domain role.

use std::collections::BTreeSet;

use super::zone::{Zone, config};
use crate::dns::Status;
use crate::dns::verify::{Plan, Report, report_json, verify};

const ROLES: [(&str, &[&str]); 4] = [
	("", &[]),
	(
		"send_only_domains = ['example.org']\n",
		&["CNAME", "MTA-STS", "SRV", "TLS-RPT"],
	),
	("receive_only_domains = ['example.org']\n", &["DKIM ed1"]),
	(
		"disabled_domains = ['example.org']\n",
		&["CNAME", "DKIM ed1", "MTA-STS", "SRV", "TLS-RPT"],
	),
];

fn plan(extra: &str) -> (tempfile::TempDir, Plan) {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), extra);
	let plan = Plan::of(&config, &config.domains, true).expect("plan");
	(dir, plan)
}

/// Every check that is not skipped has `status`, and the skipped ones are
/// those of `skipped`.
fn assert_all(reports: &[Report], status: &Status, skipped: &[&str]) {
	let mut left_out = BTreeSet::new();
	for finding in reports.iter().flat_map(|report| &report.checks) {
		if finding.check.status == Status::Skipped {
			left_out.insert(finding.check.kind.as_str());
		} else {
			assert_eq!(&finding.check.status, status, "{finding:?}");
		}
	}
	assert_eq!(
		left_out,
		skipped.iter().copied().collect::<BTreeSet<_>>(),
		"{reports:?}"
	);
}

#[tokio::test]
async fn every_record_type_is_told_apart_under_every_role() {
	for (role, skipped) in ROLES {
		let (_dir, plan) = plan(role);

		let zone = Zone::published(&plan);
		let reports = verify(&plan, &zone).await;
		assert_all(&reports, &Status::Ok, skipped);
		let types: BTreeSet<&str> = reports
			.iter()
			.flat_map(|report| &report.checks)
			.map(|finding| finding.record_type.as_str())
			.collect();
		for wanted in [
			"A", "AAAA", "CAA", "CNAME", "MX", "PTR", "SRV", "TLSA", "TXT",
		] {
			assert!(types.contains(wanted), "{role}: {wanted} in {types:?}");
		}

		assert_all(
			&verify(&plan, &Zone::default()).await,
			&Status::Missing,
			skipped,
		);

		let mut wrong = Zone::published(&plan);
		wrong.spoil();
		assert_all(&verify(&plan, &wrong).await, &Status::Missing, skipped);

		let failing = Zone {
			fail: true,
			..Zone::default()
		};
		assert_all(
			&verify(&plan, &failing).await,
			&Status::LookupError,
			skipped,
		);
	}
}

#[tokio::test]
async fn a_skipped_group_is_listed_with_its_reason_and_its_value() {
	let dir = tempfile::tempdir().expect("directory");
	let mut config = config(dir.path(), "");
	config.dns_publish.skip = vec![
		crate::dns::skip::SkipGroup::ClientLocators,
		crate::dns::skip::SkipGroup::Caa,
		crate::dns::skip::SkipGroup::Tlsa,
	];
	let plan = Plan::of(&config, &config.domains, true).expect("plan");
	let reports = verify(&plan, &Zone::default()).await;
	for kind in ["SRV", "CAA", "TLSA"] {
		let finding = reports
			.iter()
			.flat_map(|report| &report.checks)
			.find(|finding| finding.check.kind == kind)
			.expect(kind);
		assert_eq!(finding.check.status, Status::Skipped, "{finding:?}");
		assert!(finding.check.detail.contains("skipped by configuration"));
		assert!(finding.expected.is_some(), "{finding:?}");
	}
}

#[tokio::test]
async fn the_json_carries_the_value_to_publish_and_the_answers() {
	let (_dir, plan) = plan("");
	let body = report_json(&verify(&plan, &Zone::default()).await);
	let checks: Vec<&serde_json::Value> = body["groups"]
		.as_array()
		.expect("groups")
		.iter()
		.flat_map(|group| group["checks"].as_array().expect("checks"))
		.collect();
	let of = |kind: &str| {
		*checks
			.iter()
			.find(|check| check["kind"] == kind)
			.unwrap_or_else(|| {
				let kinds: Vec<&str> = checks.iter().filter_map(|c| c["kind"].as_str()).collect();
				panic!("no {kind} check among {kinds:?}")
			})
	};
	let spf = of("SPF");
	assert_eq!(spf["type"], "TXT");
	assert_eq!(spf["expected"], "v=spf1 mx -all");
	assert_eq!(spf["found"], serde_json::json!([]));
	assert_eq!(spf["required"], true);
	assert_eq!(spf["publishable"], true);
	for required in [
		"MX",
		"SPF",
		"DMARC",
		"DKIM ed1",
		"A",
		"AAAA",
		"PTR 192.0.2.1",
	] {
		assert_eq!(of(required)["required"], true, "{required}");
	}
	let ptr = of("PTR 192.0.2.1");
	assert_eq!(ptr["type"], "PTR");
	assert_eq!(ptr["expected"], "mail.example.org");
	assert_eq!(ptr["publishable"], false);
	for optional in ["SRV", "CAA", "TLS-RPT", "TLSA", "MTA-STS", "TXT"] {
		assert_eq!(of(optional)["required"], false, "{optional}");
	}
	assert_eq!(body["groups"][0]["ready"], false);
}

#[tokio::test]
async fn several_records_of_one_tag_fail_and_are_all_listed() {
	let (_dir, plan) = plan("");
	let mut zone = Zone::published(&plan);
	zone.txt
		.entry("example.org".to_string())
		.or_default()
		.push("v=spf1 -all".to_string());
	let reports = verify(&plan, &zone).await;
	let spf = reports[1]
		.checks
		.iter()
		.find(|finding| finding.check.kind == "SPF")
		.expect("SPF");
	assert_eq!(spf.check.status, Status::Missing);
	let found = spf.found.as_deref().unwrap_or_default();
	assert!(found.contains(&"v=spf1 mx -all".to_string()), "{spf:?}");
	assert!(found.contains(&"v=spf1 -all".to_string()), "{spf:?}");
}

#[tokio::test]
async fn a_text_split_in_strings_equals_the_unsplit_value() {
	let (_dir, plan) = plan("");
	let mut zone = Zone::published(&plan);
	for texts in zone.txt.values_mut() {
		for text in texts {
			let (head, tail) = text.split_at(10);
			*text = format!("\"{head}\" \"{tail}\"");
		}
	}
	assert_all(&verify(&plan, &zone).await, &Status::Ok, &[]);
}

#[tokio::test]
async fn a_published_key_that_does_not_sign_is_wrong() {
	let (_dir, plan) = plan("");
	let mut zone = Zone::published(&plan);
	let (_, stale) = crate::dkim::generate_key().expect("key");
	zone.txt
		.insert("ed1._domainkey.example.org".to_string(), vec![stale]);
	let reports = verify(&plan, &zone).await;
	let dkim = reports[1]
		.checks
		.iter()
		.find(|finding| finding.check.kind == "DKIM ed1")
		.expect("DKIM");
	assert_eq!(dkim.check.status, Status::Missing, "{dkim:?}");
	assert!(dkim.check.detail.starts_with("published p= does not match"));
}

#[tokio::test]
async fn a_key_that_cannot_be_read_is_unknown() {
	let dir = tempfile::tempdir().expect("directory");
	let config = super::zone::config_with_key(dir.path(), "", &dir.path().join("no-such-key.pem"));
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	let mut zone = Zone::published(&plan);
	zone.txt.insert(
		"ed1._domainkey.example.org".to_string(),
		vec!["v=DKIM1; k=ed25519; p=AAAA".to_string()],
	);
	let reports = verify(&plan, &zone).await;
	let dkim = reports[0]
		.checks
		.iter()
		.find(|finding| finding.check.kind == "DKIM ed1")
		.expect("DKIM");
	// Not compared: the key that would judge the published value cannot be
	// read, so the check is unknown, not skipped (it applies) and not ready.
	assert_eq!(dkim.check.status, Status::LookupError, "{dkim:?}");
	assert!(dkim.check.detail.contains("cannot be read"), "{dkim:?}");
	assert_eq!(dkim.expected, None);
	assert_eq!(reports[0].ready(), None);
}

#[tokio::test]
async fn two_copies_of_a_dkim_record_are_wrong_even_when_the_key_cannot_be_read() {
	let dir = tempfile::tempdir().expect("directory");
	let config = super::zone::config_with_key(dir.path(), "", &dir.path().join("no-such-key.pem"));
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	let mut zone = Zone::published(&plan);
	zone.txt.insert(
		"ed1._domainkey.example.org".to_string(),
		vec![
			"v=DKIM1; k=ed25519; p=AAAA".to_string(),
			"v=DKIM1; k=ed25519; p=BBBB".to_string(),
		],
	);
	let reports = verify(&plan, &zone).await;
	let dkim = reports[0]
		.checks
		.iter()
		.find(|finding| finding.check.kind == "DKIM ed1")
		.expect("DKIM");
	assert_eq!(dkim.check.status, Status::Missing, "{dkim:?}");
	assert!(dkim.check.detail.contains("2 DKIM ed1 records"), "{dkim:?}");
	assert_eq!(reports[0].ready(), Some(false));
}

#[tokio::test]
async fn a_key_that_cannot_be_read_and_an_unpublished_record_is_unknown() {
	let dir = tempfile::tempdir().expect("directory");
	let config = super::zone::config_with_key(dir.path(), "", &dir.path().join("no-such-key.pem"));
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	// The zone publishes every record the plan can compute: the DKIM record is
	// not among them, since its value is not known.
	let zone = Zone::published(&plan);
	assert!(!zone.txt.contains_key("ed1._domainkey.example.org"));
	let reports = verify(&plan, &zone).await;
	let dkim = reports[0]
		.checks
		.iter()
		.find(|finding| finding.check.kind == "DKIM ed1")
		.expect("DKIM");
	// Unknown, not drift: the operator is not told to publish a value that
	// cannot be computed.
	assert_eq!(dkim.check.status, Status::LookupError, "{dkim:?}");
	assert_eq!(dkim.expected, None);
	assert_eq!(reports[0].ready(), None);
}

#[tokio::test]
async fn found_is_null_unless_the_resolver_answered() {
	let dir = tempfile::tempdir().expect("directory");
	let mut config = config(dir.path(), "");
	config.dns_publish.skip = vec![crate::dns::skip::SkipGroup::Caa];
	let plan = Plan::of(&config, &config.domains, true).expect("plan");
	let found = |body: &serde_json::Value, kind: &str| {
		body["groups"]
			.as_array()
			.expect("groups")
			.iter()
			.flat_map(|group| group["checks"].as_array().expect("checks"))
			.find(|check| check["kind"] == kind)
			.expect("check")["found"]
			.clone()
	};

	let answered = report_json(&verify(&plan, &Zone::default()).await);
	for kind in ["SPF", "A", "PTR 192.0.2.1"] {
		assert_eq!(found(&answered, kind), serde_json::json!([]), "{kind}");
	}
	assert_eq!(found(&answered, "CAA"), serde_json::Value::Null);

	let failing = Zone {
		fail: true,
		..Zone::default()
	};
	let unanswered = report_json(&verify(&plan, &failing).await);
	for kind in ["SPF", "A", "PTR 192.0.2.1", "CAA"] {
		assert_eq!(found(&unanswered, kind), serde_json::Value::Null, "{kind}");
	}
}

#[tokio::test]
async fn forty_records_of_one_tag_are_all_listed() {
	let (_dir, plan) = plan("");
	let mut zone = Zone::published(&plan);
	let texts = zone.txt.entry("example.org".to_string()).or_default();
	let published = texts.len();
	texts.extend((0..40).map(|n| format!("v=spf1 ip4:198.51.100.{n} -all")));
	let reports = verify(&plan, &zone).await;
	let spf = reports[1]
		.checks
		.iter()
		.find(|finding| finding.check.kind == "SPF")
		.expect("SPF");
	assert_eq!(spf.check.status, Status::Missing);
	assert_eq!(spf.found.as_ref().map(Vec::len), Some(published + 40));
}

/// The records are computed once for all the domains, and each domain keeps
/// the rows it would have alone: a parent takes none of its hosted subdomain.
#[test]
fn a_domain_and_its_hosted_subdomain_keep_their_own_rows() {
	let dir = tempfile::tempdir().expect("directory");
	let mut config = super::zone::config(dir.path(), "");
	config.domains.push("sub.example.org".to_string());
	let plan = crate::dns::verify::Plan::of(&config, &config.domains, false).expect("plan");
	assert_eq!(plan.domains.len(), 2);
	for domain in &plan.domains {
		let alone = crate::dns::verify::DomainPlan::of(&config, &config.hostname, &domain.name)
			.expect("plan");
		assert_eq!(
			format!("{:?}", domain.wanted),
			format!("{:?}", alone.wanted)
		);
		assert!(!domain.wanted.is_empty());
		for wanted in &domain.wanted {
			assert!(wanted.name.ends_with(&domain.name), "{}", wanted.name);
			assert_eq!(
				wanted.name.ends_with("sub.example.org"),
				domain.name == "sub.example.org",
				"{}",
				wanted.name
			);
		}
	}
}

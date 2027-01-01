//! One outcome per test, over a table of record types and domain roles. A
//! record type the plan publishes that the table has no row for fails the
//! guard, and the message names the type and the role.

use std::collections::BTreeSet;

use super::zone::{Zone, config};
use crate::dns::Status;
use crate::dns::verify::{Plan, Report, verify};

/// The record types the table has a row for, as the checks name them.
const TYPES: [&str; 9] = [
	"A", "AAAA", "CAA", "CNAME", "MX", "PTR", "SRV", "TLSA", "TXT",
];

/// Each role of a domain, with the checks that role skips (by check kind).
const ROLES: [(&str, &str, &[&str]); 4] = [
	("plain", "", &[]),
	(
		"send_only",
		"send_only_domains = ['example.org']\n",
		&["CNAME", "MTA-STS", "SRV", "TLS-RPT"],
	),
	(
		"receive_only",
		"receive_only_domains = ['example.org']\n",
		&["DKIM ed1"],
	),
	(
		"disabled",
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

/// The first record type of `types` that the table has no row for.
fn type_without_row(types: &BTreeSet<String>) -> Option<&String> {
	types
		.iter()
		.find(|record| !TYPES.contains(&record.as_str()))
}

/// Every check of `reports` is `status`, or `Skipped` when `skipped` names
/// its kind. The message names the role, the record type and the check.
fn check_rows(reports: &[Report], role: &str, status: &Status, skipped: &[&str]) {
	for finding in reports.iter().flat_map(|report| &report.checks) {
		let (record, kind) = (finding.record_type.as_str(), finding.check.kind.as_str());
		assert!(
			TYPES.contains(&record),
			"role {role}: the plan publishes a {record} record ({kind}) with no row in the table"
		);
		let want = if skipped.contains(&kind) {
			&Status::Skipped
		} else {
			status
		};
		assert_eq!(
			&finding.check.status, want,
			"role {role}: {record} record {kind}: {finding:?}"
		);
	}
}

#[tokio::test]
async fn a_right_record_of_every_type_is_ok_under_every_role() {
	for (role, extra, skipped) in ROLES {
		let (_dir, plan) = plan(extra);
		let zone = Zone::published(&plan);
		check_rows(&verify(&plan, &zone).await, role, &Status::Ok, skipped);
	}
}

#[tokio::test]
async fn an_absent_record_of_every_type_is_missing_under_every_role() {
	for (role, extra, skipped) in ROLES {
		let (_dir, plan) = plan(extra);
		let reports = verify(&plan, &Zone::default()).await;
		check_rows(&reports, role, &Status::Missing, skipped);
	}
}

#[tokio::test]
async fn a_wrong_record_of_every_type_is_missing_under_every_role() {
	for (role, extra, skipped) in ROLES {
		let (_dir, plan) = plan(extra);
		let mut zone = Zone::published(&plan);
		zone.spoil();
		check_rows(&verify(&plan, &zone).await, role, &Status::Missing, skipped);
	}
}

#[tokio::test]
async fn a_record_that_cannot_be_looked_up_is_a_lookup_error_under_every_role() {
	for (role, extra, skipped) in ROLES {
		let (_dir, plan) = plan(extra);
		let failing = Zone {
			fail: true,
			..Zone::default()
		};
		let reports = verify(&plan, &failing).await;
		check_rows(&reports, role, &Status::LookupError, skipped);
	}
}

#[tokio::test]
async fn a_record_the_role_does_not_use_is_skipped_under_every_role() {
	for (role, extra, skipped) in ROLES {
		let (_dir, plan) = plan(extra);
		let reports = verify(&plan, &Zone::default()).await;
		let skipped_kinds: BTreeSet<&str> = reports
			.iter()
			.flat_map(|report| &report.checks)
			.filter(|finding| finding.check.status == Status::Skipped)
			.map(|finding| finding.check.kind.as_str())
			.collect();
		assert_eq!(
			skipped_kinds,
			skipped.iter().copied().collect::<BTreeSet<_>>(),
			"role {role}: the checks skipped are not the ones the role skips"
		);
	}
}

#[test]
fn a_record_type_without_a_row_is_named_by_the_guard() {
	let (_dir, plan) = plan("");
	let host = plan.host.iter().flat_map(|host| &host.wanted);
	let published: BTreeSet<String> = host
		.chain(plan.domains.iter().flat_map(|domain| &domain.wanted))
		.map(|wanted| wanted.record_type.as_str().to_string())
		.collect();
	assert_eq!(type_without_row(&published), None, "{published:?}");

	let gained: BTreeSet<String> = ["TXT".to_string(), "SVCB".to_string()].into();
	assert_eq!(
		type_without_row(&gained).map(String::as_str),
		Some("SVCB"),
		"a record type the plan gains must name itself"
	);
}

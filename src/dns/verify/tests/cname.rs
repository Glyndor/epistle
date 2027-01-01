//! The CNAME records that `dns-records` prints are judged: the name must name
//! the expected target, and an address that leads to it is accepted.

use std::net::{IpAddr, Ipv4Addr};

use super::zone::{Zone, config};
use crate::dns::verify::{Plan, Report, verify};
use crate::dns::{Check, Status};

const AUTOCONFIG: &str = "autoconfig.example.org";

fn plan() -> (tempfile::TempDir, Plan) {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let plan = Plan::of(&config, &config.domains, true).expect("plan");
	(dir, plan)
}

/// The check of the autoconfig CNAME record.
fn autoconfig(reports: &[Report]) -> Check {
	reports
		.iter()
		.flat_map(|report| &report.checks)
		.find(|finding| finding.check.kind == "CNAME" && finding.check.name == AUTOCONFIG)
		.map(|finding| finding.check.clone())
		.expect("autoconfig CNAME check")
}

#[tokio::test]
async fn a_cname_to_the_expected_target_is_ok() {
	let (_dir, plan) = plan();
	let zone = Zone::published(&plan);
	let check = autoconfig(&verify(&plan, &zone).await);
	assert_eq!(check.status, Status::Ok, "{check:?}");
}

#[tokio::test]
async fn a_cname_to_another_target_is_missing() {
	let (_dir, plan) = plan();
	let mut zone = Zone::published(&plan);
	zone.values.insert(
		format!("CNAME {AUTOCONFIG}"),
		vec!["elsewhere.example.net".to_string()],
	);
	let check = autoconfig(&verify(&plan, &zone).await);
	assert_eq!(check.status, Status::Missing, "{check:?}");
	assert!(check.detail.contains("elsewhere.example.net"), "{check:?}");
}

#[tokio::test]
async fn a_missing_cname_is_missing() {
	let (_dir, plan) = plan();
	let mut zone = Zone::published(&plan);
	zone.values.remove(&format!("CNAME {AUTOCONFIG}"));
	let check = autoconfig(&verify(&plan, &zone).await);
	assert_eq!(check.status, Status::Missing, "{check:?}");
	assert!(check.detail.contains("no CNAME record"), "{check:?}");
}

#[tokio::test]
async fn an_address_that_leads_to_the_target_is_accepted_and_named() {
	let (_dir, plan) = plan();
	let mut zone = Zone::published(&plan);
	zone.values.remove(&format!("CNAME {AUTOCONFIG}"));
	zone.addresses.insert(
		AUTOCONFIG.to_string(),
		vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
	);
	let check = autoconfig(&verify(&plan, &zone).await);
	assert_eq!(check.status, Status::Ok, "{check:?}");
	assert!(check.detail.contains("an address at"), "{check:?}");
}

#[tokio::test]
async fn the_cname_target_is_compared_without_case_and_final_dot() {
	let (_dir, plan) = plan();
	let mut zone = Zone::published(&plan);
	zone.values.insert(
		format!("CNAME {AUTOCONFIG}"),
		vec!["MAIL.Example.ORG.".to_string()],
	);
	let check = autoconfig(&verify(&plan, &zone).await);
	assert_eq!(check.status, Status::Ok, "{check:?}");
}

#[tokio::test]
async fn an_address_set_that_leads_elsewhere_too_is_missing() {
	let (_dir, plan) = plan();
	let mut zone = Zone::published(&plan);
	zone.values.remove(&format!("CNAME {AUTOCONFIG}"));
	zone.addresses.insert(
		AUTOCONFIG.to_string(),
		vec![
			IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
			IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
		],
	);
	let check = autoconfig(&verify(&plan, &zone).await);
	assert_eq!(check.status, Status::Missing, "{check:?}");
}

//! A domain behind a gateway is verified against the exchangers
//! `[mx_expected]` lists for it.

use super::zone::{Zone, config};
use crate::dns::Status;
use crate::dns::verify::{Plan, verify};

const ONE: &str = "'gw.example.net'";
const TWO: &str = "'gw.example.net', 'gw2.example.net'";

async fn mx(listed: &str, answer: &str) -> Status {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(
		dir.path(),
		&format!("[mx_expected]\n'example.org' = [{listed}]\n"),
	);
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	let mut zone = Zone::published(&plan);
	zone.mx
		.insert("example.org".to_string(), vec![answer.to_string()]);
	verify(&plan, &zone)
		.await
		.into_iter()
		.flat_map(|report| report.checks)
		.find(|finding| finding.check.kind == "MX")
		.expect("MX")
		.check
		.status
}

#[tokio::test]
async fn the_mail_host_in_place_of_the_gateway_is_missing() {
	assert_eq!(mx(ONE, "mail.example.org").await, Status::Missing);
}

#[tokio::test]
async fn the_gateway_is_ok() {
	assert_eq!(mx(ONE, "gw.example.net").await, Status::Ok);
}

#[tokio::test]
async fn any_one_of_two_exchangers_is_enough() {
	assert_eq!(mx(TWO, "gw.example.net").await, Status::Ok);
	assert_eq!(mx(TWO, "gw2.example.net").await, Status::Ok);
	assert_eq!(mx(TWO, "mail.example.org").await, Status::Missing);
}

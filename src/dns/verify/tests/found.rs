//! The bounds on the answers a finding lists, and what the SPF record of a
//! sending domain is judged by.

use super::zone::{Zone, config};
use crate::dns::Status;
use crate::dns::verify::{Plan, report_json, verify};

/// The SPF check of `example.org` when its TXT answers are `answers`, built
/// from the published SPF record.
async fn spf(answers: impl FnOnce(String) -> Vec<String>) -> serde_json::Value {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	let mut zone = Zone::published(&plan);
	let record = zone.txt["example.org"]
		.iter()
		.find(|text| text.starts_with("v=spf1"))
		.expect("SPF")
		.clone();
	zone.txt.insert("example.org".to_string(), answers(record));
	zone.broken.push("down.example.org".to_string());
	report_json(&verify(&plan, &zone).await)["groups"][0]["checks"]
		.as_array()
		.expect("checks")
		.iter()
		.find(|check| check["kind"] == "SPF")
		.expect("SPF")
		.clone()
}

#[tokio::test]
async fn one_value_and_one_answer_past_the_bounds_are_cut() {
	let check = spf(|record| {
		let mut texts = vec!["x".repeat(4097), record];
		texts.extend((2..257).map(|n| format!("text {n}")));
		texts
	})
	.await;
	let found = check["found"].as_array().expect("found");
	assert_eq!(found.len(), 256);
	assert_eq!(found[0].as_str().map(str::len), Some(4096));
	assert_eq!(found[255], "text 255");
}

#[tokio::test]
async fn an_expected_record_past_the_bound_is_still_judged() {
	let check = spf(|record| {
		let mut texts: Vec<String> = (1..300).map(|n| format!("text {n}")).collect();
		texts.push(record);
		texts
	})
	.await;
	assert_eq!(
		check["status"],
		crate::dns::verify::status_name(&Status::Ok),
		"{check}"
	);
	let found = check["found"].as_array().expect("found");
	assert_eq!(found.len(), 256);
	assert!(!found.contains(&check["expected"]), "{check}");
}

#[tokio::test]
async fn a_record_that_refuses_the_server_is_missing_with_the_outcome() {
	let check = spf(|_| vec!["v=spf1 -all".to_string()]).await;
	assert_eq!(
		check["status"],
		crate::dns::verify::status_name(&Status::Missing),
		"{check}"
	);
	let detail = check["detail"].as_str().expect("detail");
	assert!(detail.starts_with("fail for 192.0.2.1"), "{check}");
}

#[tokio::test]
async fn a_record_that_authorises_every_address_is_ok() {
	let record = "v=spf1 ip4:192.0.2.1 ip6:2001:db8::1 -all";
	let check = spf(|_| vec![record.to_string()]).await;
	assert_eq!(
		check["status"],
		crate::dns::verify::status_name(&Status::Ok),
		"{check}"
	);
}

#[tokio::test]
async fn a_lookup_that_fails_during_the_evaluation_is_not_drift() {
	let check = spf(|_| vec!["v=spf1 a:down.example.org -all".to_string()]).await;
	assert_eq!(
		check["status"],
		crate::dns::verify::status_name(&Status::LookupError),
		"{check}"
	);
}

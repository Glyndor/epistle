//! Giving the lines that predate the identifier the one their account holds
//! now.

use super::base::{log_root, sample_record};
use super::*;
use crate::directory_store::AccountId;

const DAY: u64 = 1_700_000_000; // 2023-11-14 UTC
const TODAY: u64 = DAY + 2 * 86_400; // 2023-11-16 UTC

fn lines(data_dir: &std::path::Path, day: &str) -> Vec<serde_json::Value> {
	let body =
		std::fs::read_to_string(log_root(data_dir).join(format!("{day}.jsonl"))).expect("file");
	body.lines()
		.map(|line| serde_json::from_str(line).expect("json"))
		.collect()
}

#[test]
fn a_line_of_an_earlier_day_gets_the_identifier_of_its_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let (held, other) = (AccountId::new(), AccountId::new());
	let to = "bob@elsewhere.example";
	let old = sample_record(DAY, to, DeliveryOutcome::Delivered);
	let stamped = sample_record(DAY + 1, to, DeliveryOutcome::Delivered);
	let mut relayed = sample_record(DAY + 2, to, DeliveryOutcome::Delivered);
	relayed.account = None;
	let mut nameless = sample_record(DAY + 3, to, DeliveryOutcome::Delivered);
	nameless.account = Some("somebody@example.org".into());
	log.append_stamped(&old, None).expect("append");
	log.append_stamped(&stamped, Some(other)).expect("append");
	log.append_stamped(&relayed, None).expect("append");
	log.append_stamped(&nameless, None).expect("append");

	let id_of = |name: &str| (name == "alice@example.org").then_some(held);
	assert_eq!(log.fill_account_ids(id_of, TODAY).expect("fill"), 1);
	let written = lines(dir.path(), "2023-11-14");
	assert_eq!(written[0]["account_id"], held.to_string());
	assert_eq!(
		written[1]["account_id"],
		other.to_string(),
		"never rewritten"
	);
	assert!(written[2].get("account_id").is_none());
	assert!(
		written[3].get("account_id").is_none(),
		"its account has none"
	);

	let listed = log.list(None, |_| true).expect("list");
	assert_eq!(listed.len(), 4, "every line still reads as a record");
	assert_eq!(log.fill_account_ids(id_of, TODAY).expect("again"), 0);
}

#[test]
fn the_file_of_today_is_left_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let record = sample_record(TODAY, "bob@elsewhere.example", DeliveryOutcome::Delivered);
	log.append_stamped(&record, None).expect("append");
	let path = log_root(dir.path()).join("2023-11-16.jsonl");
	let written = std::fs::read(&path).expect("file");
	let held = AccountId::new();
	assert_eq!(
		log.fill_account_ids(|_| Some(held), TODAY).expect("fill"),
		0
	);
	assert_eq!(std::fs::read(&path).expect("file"), written);
}

#[test]
fn a_log_that_was_never_written_has_nothing_to_fill() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let held = AccountId::new();
	assert_eq!(
		log.fill_account_ids(|_| Some(held), TODAY).expect("fill"),
		0
	);
	assert!(!log_root(dir.path()).exists());
}

//! The account identifier written on the line of a record that names an
//! account.

use super::base::{log_root, sample_record};
use super::*;
use crate::directory_store::AccountId;

const DAY: u64 = 1_700_000_000; // 2023-11-14 UTC

fn only_line(data_dir: &std::path::Path) -> String {
	let body = std::fs::read_to_string(log_root(data_dir).join("2023-11-14.jsonl")).expect("file");
	assert_eq!(body.lines().count(), 1, "{body}");
	body.lines().next().expect("a line").to_string()
}

#[test]
fn the_identifier_is_written_next_to_the_account_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let id = AccountId::new();
	let record = sample_record(DAY, "bob@elsewhere.example", DeliveryOutcome::Delivered);
	log.append_stamped(&record, Some(id)).expect("append");
	let value: serde_json::Value = serde_json::from_str(&only_line(dir.path())).expect("json");
	assert_eq!(value["account"], "alice@example.org");
	assert_eq!(value["account_id"], id.to_string());
}

#[test]
fn the_line_still_reads_as_the_record_it_was() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let record = sample_record(DAY, "bob@elsewhere.example", DeliveryOutcome::Delivered);
	log.append_stamped(&record, Some(AccountId::new()))
		.expect("append");
	let read: DeliveryRecord = serde_json::from_str(&only_line(dir.path())).expect("record");
	assert_eq!(
		read, record,
		"a reader of the old shape ignores the extra key"
	);
	let listed = log.list(None, |_| true).expect("list");
	assert_eq!(listed, vec![record]);
}

#[test]
fn a_record_without_an_identifier_or_without_an_account_has_the_old_shape() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let record = sample_record(DAY, "bob@elsewhere.example", DeliveryOutcome::Delivered);
	log.append_stamped(&record, None).expect("append");
	assert!(!only_line(dir.path()).contains("account_id"));

	let other = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(other.path(), 30);
	let mut relayed = sample_record(DAY, "bob@elsewhere.example", DeliveryOutcome::Delivered);
	relayed.account = None;
	log.append_stamped(&relayed, Some(AccountId::new()))
		.expect("append");
	assert!(!only_line(other.path()).contains("account_id"));
}

#[test]
fn append_writes_the_identifier_the_process_knows_for_the_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let id = AccountId::new();
	crate::log_id::set_for_tests("log-id-known@example.org", id);
	let mut record = sample_record(DAY, "bob@elsewhere.example", DeliveryOutcome::Delivered);
	record.account = Some("log-id-known@example.org".into());
	log.append(&record).expect("append");
	assert!(only_line(dir.path()).contains(&format!("\"account_id\":\"{id}\"")));
}

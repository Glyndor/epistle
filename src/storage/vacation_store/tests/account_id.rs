//! The account identifier kept next to a vacation setting.

use super::*;
use crate::directory_store::AccountId;

fn away() -> VacationSetting {
	VacationSetting {
		is_enabled: true,
		from_date: None,
		to_date: None,
		subject: Some("OOO".to_string()),
		text_body: Some("Away.".to_string()),
		html_body: None,
	}
}

fn file_text(dir: &Path, account: &str) -> String {
	fs::read_to_string(vacation_file(dir, account).expect("path")).expect("file")
}

#[test]
fn the_identifier_is_written_next_to_the_setting_and_read_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	write_as(dir.path(), "vac-id-alice", &away(), Some(id)).expect("write");
	let text = file_text(dir.path(), "vac-id-alice");
	assert!(text.contains(&format!("\"account_id\":\"{id}\"")), "{text}");
	assert_eq!(
		read_as(dir.path(), "vac-id-alice", Some(id)).expect("read"),
		away()
	);
}

#[test]
fn a_setting_without_an_identifier_has_the_old_shape_and_reads_for_any_holder() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_as(dir.path(), "vac-id-old", &away(), None).expect("write");
	assert!(!file_text(dir.path(), "vac-id-old").contains("account_id"));
	for current in [None, Some(AccountId::new())] {
		assert_eq!(
			read_as(dir.path(), "vac-id-old", current).expect("read"),
			away()
		);
	}
}

#[test]
fn a_setting_written_for_an_account_that_held_another_identifier_is_not_inherited() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_as(dir.path(), "vac-id-reuse", &away(), Some(AccountId::new())).expect("write");
	let read = read_as(dir.path(), "vac-id-reuse", Some(AccountId::new())).expect("read");
	assert_eq!(read, VacationSetting::disabled());
	assert!(
		vacation_file(dir.path(), "vac-id-reuse")
			.expect("path")
			.exists(),
		"the file is left where it is"
	);
}

#[test]
fn an_identifier_that_is_not_one_reads_as_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_as(dir.path(), "vac-id-junk", &away(), None).expect("write");
	let path = vacation_file(dir.path(), "vac-id-junk").expect("path");
	let mut json: serde_json::Value =
		serde_json::from_slice(&fs::read(&path).expect("file")).expect("json");
	json["account_id"] = serde_json::json!("not-an-id");
	fs::write(&path, serde_json::to_vec(&json).expect("bytes")).expect("rewrite");
	assert_eq!(
		read_as(dir.path(), "vac-id-junk", Some(AccountId::new())).expect("read"),
		away()
	);
}

#[test]
fn write_stamps_the_identifier_the_process_knows() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	crate::log_id::set_for_tests("vac-id-known", id);
	write(dir.path(), "vac-id-known", &away()).expect("write");
	assert!(file_text(dir.path(), "vac-id-known").contains(&id.to_string()));
	assert_eq!(read(dir.path(), "vac-id-known").expect("read"), away());
}

#[test]
fn the_file_holds_the_state_and_the_identifier_and_both_are_read_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	crate::log_id::set_for_tests("vac-id-both", id);
	write(dir.path(), "vac-id-both", &away()).expect("write");
	let text = file_text(dir.path(), "vac-id-both");
	assert!(text.contains("\"state\""), "{text}");
	assert!(text.contains(&id.to_string()), "{text}");
	let stored = read_versioned(dir.path(), "vac-id-both").expect("read");
	assert_eq!(stored.setting, away());
	assert_ne!(stored.state, uuid::Uuid::nil());
}

#[test]
fn a_versioned_read_of_a_setting_written_for_another_identifier_finds_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_as(
		dir.path(),
		"vac-id-versioned",
		&away(),
		Some(AccountId::new()),
	)
	.expect("write");
	crate::log_id::set_for_tests("vac-id-versioned", AccountId::new());
	let stored = read_versioned(dir.path(), "vac-id-versioned").expect("read");
	assert_eq!(stored.setting, VacationSetting::disabled());
	assert_eq!(stored.state, uuid::Uuid::nil());
}

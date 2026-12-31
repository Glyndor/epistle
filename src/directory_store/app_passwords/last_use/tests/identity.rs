//! Which credential a record belongs to.

use super::*;
use crate::directory_store::app_passwords::last_use::settle;
use crate::storage::lock::FileLock;

/// A store holding `credential` for alice, in a directory of its own.
fn holding(credential: AppPassword) -> (tempfile::TempDir, AppPasswordStore) {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", credential).expect("add");
	(dir, store)
}

/// Another credential under the same label.
fn replacement(created_at: u64) -> AppPassword {
	AppPassword {
		hash: "$argon2id$another".to_string(),
		created_at: Some(created_at),
		..app()
	}
}

#[test]
fn a_replacement_made_in_the_same_second_is_recorded_within_the_hour() {
	let (dir, mut store) = holding(app());
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	store.remove("alice", "phone").expect("remove");
	let next = replacement(1_000);
	store.add("alice", next.clone()).expect("add");
	recorder.note_at("alice", &next, None, Protocol::Imaps, 10_100);
	recorder.flush();
	let uses = Uses::load(dir.path()).expect("load");
	assert_eq!(uses.of("alice", &next).map(|used| used.at), Some(10_100));
}

#[test]
fn a_replacement_under_the_label_is_recorded_within_the_hour() {
	let (dir, mut store) = holding(app());
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	store.remove("alice", "phone").expect("remove");
	let next = replacement(2_000);
	store.add("alice", next.clone()).expect("add");
	recorder.note_at("alice", &next, None, Protocol::Imaps, 10_001);
	recorder.flush();
	let uses = Uses::load(dir.path()).expect("load");
	assert_eq!(uses.of("alice", &next).map(|used| used.at), Some(10_001));
}

#[test]
fn a_record_without_the_later_fields_still_loads() {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = r#"{"records":[{"account":"alice","label":"phone","created_at":1000,"at":5000,"protocol":"imaps"}]}"#;
	std::fs::write(dir.path().join(FILE), text).expect("write");
	assert_eq!(stored(dir.path()), Some(5_000));
}

#[test]
fn the_record_carries_the_number_of_the_credential() {
	let credential = AppPassword {
		hash: "$argon2id$one".to_string(),
		..app()
	};
	let (dir, _store) = holding(credential.clone());
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &credential, None, Protocol::Imaps, 10_000);
	recorder.flush();
	let records = Uses::load(dir.path()).expect("load").records;
	assert_eq!(records.len(), 1);
	assert_eq!(records[0].number, Some(credential.current_number()));
}

#[test]
fn nothing_known_of_a_credential_is_not_unused() {
	let undated = AppPassword {
		created_at: None,
		..app()
	};
	assert!(!Uses::default().unused("alice", &undated, u64::MAX));
}

#[test]
fn credentials_that_cannot_be_read_record_nothing() {
	let (dir, _store) = holding(app());
	std::fs::write(dir.path().join("app_passwords.toml"), "not toml").expect("write");
	let queued = record("phone", Some(1_000), 10_000, Protocol::Imaps, None);
	write(dir.path(), queued).expect("no failure");
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	assert_eq!(stored(dir.path()), None);
}

#[test]
fn an_account_named_in_other_capitals_is_the_same_account() {
	let (dir, _store) = holding(app());
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("ALICE", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	let uses = Uses::load(dir.path()).expect("load");
	assert_eq!(uses.records[0].account, "alice");
	assert_eq!(uses.of("ALICE", &app()).map(|used| used.at), Some(10_000));
}

#[test]
fn the_same_label_of_two_accounts_has_two_records() {
	let (dir, mut store) = holding(app());
	store.add("bob", app()).expect("add");
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.note_at("bob", &app(), None, Protocol::Imaps, 10_001);
	recorder.flush();
	assert_eq!(Uses::load(dir.path()).expect("load").records.len(), 2);
}

#[test]
fn a_record_of_a_credential_made_at_another_time_is_settled_away() {
	let dir = tempfile::tempdir().expect("tempdir");
	let uses = Uses {
		since: Some(10_000),
		records: vec![record("phone", Some(1_000), 10_000, Protocol::Imaps, None)],
	};
	let text = serde_json::to_string(&uses).expect("serialize");
	std::fs::write(dir.path().join(FILE), text).expect("write");
	settle(dir.path(), &[("alice".to_string(), replacement(2_000))]);
	assert!(Uses::load(dir.path()).expect("load").records.is_empty());
}

fn written(dir: &Path, records: Vec<Record>) {
	let uses = Uses {
		since: Some(1),
		records,
	};
	let text = serde_json::to_string(&uses).expect("serialize");
	std::fs::write(dir.join(FILE), text).expect("write");
}

#[test]
fn a_replacement_made_in_the_same_second_shows_no_use_of_the_one_before() {
	let next = replacement(1_000);
	let (dir, _store) = holding(next.clone());
	let ip: IpAddr = "192.0.2.1".parse().expect("address");
	let left = record("phone", Some(1_000), 20_000, Protocol::Imaps, Some(ip));
	written(dir.path(), vec![left]);
	let uses = Uses::load(dir.path()).expect("load");
	assert_eq!(uses.of("alice", &next), None);
	settle(dir.path(), &[("alice".to_string(), next.clone())]);
	assert!(Uses::load(dir.path()).expect("load").records.is_empty());
	// Its own use, older than the one before it, is recorded.
	written(
		dir.path(),
		vec![record(
			"phone",
			Some(1_000),
			20_000,
			Protocol::Imaps,
			Some(ip),
		)],
	);
	let own = Record {
		number: Some(next.current_number()),
		..record("phone", Some(1_000), 10_000, Protocol::Pop3s, None)
	};
	write(dir.path(), own).expect("write");
	let uses = Uses::load(dir.path()).expect("load");
	assert_eq!(uses.records.len(), 1);
	assert_eq!(uses.of("alice", &next).map(|used| used.at), Some(10_000));
}

#[test]
fn a_record_without_a_number_is_named_by_label_and_time_of_making() {
	let (dir, _store) = holding(app());
	let old = Record {
		number: None,
		..record("phone", Some(1_000), 5_000, Protocol::Imaps, None)
	};
	written(dir.path(), vec![old]);
	settle(dir.path(), &[("alice".to_string(), app())]);
	assert_eq!(stored(dir.path()), Some(5_000));
}

/// A history holding alice's use, whose credential was revoked while the
/// history was locked.
fn revoked_while_locked() -> (tempfile::TempDir, AppPasswordStore) {
	let (dir, mut store) = holding(app());
	let ip: IpAddr = "192.0.2.1".parse().expect("address");
	let used = record("phone", Some(1_000), 10_000, Protocol::Imaps, Some(ip));
	write(dir.path(), used).expect("write");
	let held = FileLock::acquire(&lock_path(&dir.path().join(FILE))).expect("lock");
	store.remove("alice", "phone").expect("remove");
	assert!(store.for_account("alice").is_empty());
	assert_eq!(Uses::load(dir.path()).expect("load").records.len(), 1);
	drop(held);
	(dir, store)
}

#[test]
fn a_record_left_by_a_locked_history_goes_at_the_next_write() {
	let (dir, mut store) = revoked_while_locked();
	let other = AppPassword {
		label: "tablet".to_string(),
		hash: "$argon2id$another".to_string(),
		..app()
	};
	store.add("alice", other.clone()).expect("add");
	let recorder = UseRecorder::new(dir.path());
	// The start has dropped it; put it back to see the write drop it too.
	written(
		dir.path(),
		vec![record("phone", Some(1_000), 10_000, Protocol::Imaps, None)],
	);
	recorder.note_at("alice", &other, None, Protocol::Imaps, 20_000);
	recorder.flush();
	let records = Uses::load(dir.path()).expect("load").records;
	let labels: Vec<_> = records.iter().map(|r| r.label.as_str()).collect();
	assert_eq!(labels, ["tablet"]);
}

#[test]
fn a_record_left_by_a_locked_history_goes_at_the_next_start() {
	let (dir, _store) = revoked_while_locked();
	UseRecorder::new(dir.path());
	assert!(Uses::load(dir.path()).expect("load").records.is_empty());
}

#[test]
fn a_rename_not_yet_carried_to_the_history_keeps_the_record() {
	let (dir, mut store) = holding(app());
	let used = record("phone", Some(1_000), 10_000, Protocol::Imaps, None);
	write(dir.path(), used).expect("write");
	let held = FileLock::acquire(&lock_path(&dir.path().join(FILE))).expect("lock");
	store.rename("alice", "phone", "mobile").expect("rename");
	drop(held);
	UseRecorder::new(dir.path());
	let records = Uses::load(dir.path()).expect("load").records;
	assert_eq!(records.len(), 1);
	assert_eq!(records[0].label, "mobile");
}

#[test]
fn the_recorder_forgets_a_credential_that_is_gone() {
	let (dir, mut store) = holding(app());
	let other = AppPassword {
		label: "tablet".to_string(),
		hash: "$argon2id$another".to_string(),
		..app()
	};
	store.add("alice", other.clone()).expect("add");
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	store.remove("alice", "phone").expect("remove");
	recorder.note_at("alice", &other, None, Protocol::Imaps, 10_001);
	recorder.flush();
	let handed = recorder.handed.lock().expect("handed");
	let labels: Vec<_> = handed.keys().map(|(_, label, _)| label.as_str()).collect();
	assert_eq!(labels, ["tablet"]);
}

#[test]
fn credentials_that_cannot_be_read_drop_no_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	let used = record("phone", Some(1_000), 10_000, Protocol::Imaps, None);
	written(dir.path(), vec![used]);
	std::fs::write(dir.path().join("app_passwords.toml"), "[").expect("write");
	UseRecorder::new(dir.path());
	assert_eq!(Uses::load(dir.path()).expect("load").records.len(), 1);
}

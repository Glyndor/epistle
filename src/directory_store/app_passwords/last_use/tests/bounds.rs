//! The size of the history, the work of settling it, and a clock that went
//! back.

use super::*;

fn numbered(label: String, at: u64) -> Record {
	record(&label, Some(1_000), at, Protocol::Imaps, None)
}

#[test]
fn what_is_written_leaves_out_the_oldest_records_to_fit() {
	let uses = Uses {
		since: Some(1),
		records: [30, 10, 40, 20]
			.map(|at| numbered(format!("label-{at}"), at))
			.to_vec(),
	};
	let whole = serde_json::to_string(&uses).expect("serialize");
	assert_eq!(fitted(&uses, whole.len() as u64).expect("fit"), whole);
	let cap = whole.len() as u64 - 1;
	let text = fitted(&uses, cap).expect("fit");
	assert!(text.len() as u64 <= cap);
	let kept = parse(&text).expect("read back");
	assert_eq!(kept.since, Some(1));
	let times: Vec<u64> = kept.records.iter().map(|r| r.used.at).collect();
	assert_eq!(times, [40, 30, 20]);
	let none = parse(&fitted(&uses, 0).expect("fit")).expect("read back");
	assert!(none.records.is_empty());
}

#[test]
fn a_history_past_the_read_limit_is_written_so_that_it_loads() {
	let dir = tempfile::tempdir().expect("tempdir");
	let long = "x".repeat(1024 * 1024);
	rewrite(&dir.path().join(FILE), |uses| {
		uses.records = (0..17)
			.map(|at| numbered(format!("{at}-{long}"), at))
			.collect();
		true
	})
	.expect("write");
	let length = std::fs::metadata(dir.path().join(FILE))
		.expect("file")
		.len();
	assert!(length <= MAX_FILE_BYTES);
	let records = Uses::load(dir.path()).expect("load").records;
	assert_eq!(records.len(), 15);
	assert!(records.iter().all(|record| record.used.at >= 2));
}

#[test]
fn a_file_longer_than_the_read_limit_is_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = format!("{{\"records\":[{}]}}", " ".repeat(17 * 1024 * 1024));
	std::fs::write(dir.path().join(FILE), text).expect("write");
	let error = Uses::load(dir.path()).expect_err("cut short");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn settling_reads_each_credential_once_and_keeps_only_exact_matches() {
	let names: Vec<String> = (0..500).map(|n| format!("account-{n}")).collect();
	let mut records: Vec<Record> = names
		.iter()
		.map(|name| Record {
			account: name.clone(),
			..numbered("phone".to_string(), 1)
		})
		.collect();
	let other_label = Record {
		account: names[0].clone(),
		..numbered("tablet".to_string(), 1)
	};
	let other_time = Record {
		account: names[1].clone(),
		..record("phone", Some(2_000), 1, Protocol::Imaps, None)
	};
	records.extend([other_label, other_time]);
	let mut read = 0;
	let held = names
		.iter()
		.map(|name| Held {
			account: name,
			label: "phone",
			created_at: Some(1_000),
			number: app().current_number(),
			rotated_from: 0,
		})
		.inspect(|_| read += 1);
	assert!(retain_held(&mut records, held));
	assert_eq!(read, 500);
	assert_eq!(records.len(), 500);
	assert!(
		records
			.iter()
			.all(|r| r.label == "phone" && r.created_at == Some(1_000))
	);
}

#[test]
fn a_clock_that_went_back_does_not_hold_back_the_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	AppPasswordStore::open(dir.path())
		.expect("open")
		.add("alice", app())
		.expect("add");
	let ahead = crate::storage::delivery_log::now_epoch() + 100_000;
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, ahead);
	recorder.flush();
	assert_eq!(stored(dir.path()), Some(ahead));
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	assert_eq!(stored(dir.path()), Some(10_000));
}

#[test]
fn what_is_remembered_of_the_hand_off_is_bounded() {
	let key = |n: usize| ("alice".to_string(), format!("label-{n}"), Protocol::Imaps);
	let mut handed = Handed::new();
	for n in 0..MAX_HANDED {
		remember(&mut handed, key(n), (None, 0, 10_000 + u64::from(n > 0)));
	}
	remember(&mut handed, key(MAX_HANDED), (None, 0, 10_002));
	assert_eq!(handed.len(), MAX_HANDED);
	assert!(!handed.contains_key(&key(0)));
	assert!(handed.contains_key(&key(MAX_HANDED)));
	let later = 10_002 + WRITE_EVERY_SECS;
	remember(&mut handed, key(MAX_HANDED + 1), (None, 0, later));
	assert_eq!(handed.len(), 1);
}

#[test]
fn updating_a_key_of_a_full_hand_off_evicts_nothing() {
	let key = |n: usize| ("alice".to_string(), format!("label-{n}"), Protocol::Imaps);
	let mut handed = Handed::new();
	for n in 0..MAX_HANDED {
		remember(&mut handed, key(n), (None, 0, 10_000));
	}
	remember(&mut handed, key(0), (None, 0, 10_000 + WRITE_EVERY_SECS));
	assert_eq!(handed.len(), MAX_HANDED);
}

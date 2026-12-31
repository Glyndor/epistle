mod bounds;
mod identity;
mod rotation;

use super::*;

fn app() -> AppPassword {
	AppPassword {
		label: "phone".to_string(),
		hash: "$argon2id$placeholder".to_string(),
		number: 0,
		rotated_from: 0,
		expires_at: None,
		ip_cidr: None,
		save_sent: None,
		account_id: None,
		protocols: None,
		created_at: Some(1_000),
	}
}

fn stored(dir: &Path) -> Option<u64> {
	Uses::load(dir)
		.expect("load")
		.of("alice", &app())
		.map(|used| used.at)
}

#[test]
fn writes_are_an_hour_apart_for_each_protocol() {
	let dir = tempfile::tempdir().expect("tempdir");
	AppPasswordStore::open(dir.path())
		.expect("open")
		.add("alice", app())
		.expect("add");
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	assert_eq!(stored(dir.path()), Some(10_000));
	let before_the_hour = 10_000 + WRITE_EVERY_SECS - 1;
	recorder.note_at("alice", &app(), None, Protocol::Imaps, before_the_hour);
	recorder.flush();
	assert_eq!(stored(dir.path()), Some(10_000));
	recorder.note_at("alice", &app(), None, Protocol::Pop3s, before_the_hour);
	recorder.flush();
	assert_eq!(stored(dir.path()), Some(before_the_hour));
	let after = 10_000 + WRITE_EVERY_SECS;
	recorder.note_at("alice", &app(), None, Protocol::Imaps, after);
	recorder.flush();
	assert_eq!(stored(dir.path()), Some(after));
}

#[test]
fn a_credential_that_is_gone_is_not_recorded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let recorder = UseRecorder::new(dir.path());
	recorder.note_at("alice", &app(), None, Protocol::Imaps, 10_000);
	recorder.flush();
	assert_eq!(stored(dir.path()), None);
}

#[test]
fn unused_counts_from_the_last_use_or_the_making() {
	let uses = Uses::default();
	let due = 1_000 + UNUSED_AFTER_SECS;
	assert!(!uses.unused("alice", &app(), due - 1));
	assert!(uses.unused("alice", &app(), due));
}

#[test]
fn a_history_that_began_later_counts_from_its_start() {
	let uses = Uses {
		since: Some(5_000_000),
		records: Vec::new(),
	};
	assert!(!uses.unused("alice", &app(), 1_000 + UNUSED_AFTER_SECS));
	assert!(uses.unused("alice", &app(), 5_000_000 + UNUSED_AFTER_SECS));
}

fn record(
	label: &str,
	created_at: Option<u64>,
	at: u64,
	protocol: Protocol,
	ip: Option<IpAddr>,
) -> Record {
	Record {
		account: "alice".to_string(),
		label: label.to_string(),
		created_at,
		number: Some(app().current_number()),
		used: LastUse { at, ip, protocol },
	}
}

fn loaded(dir: &Path) -> Option<LastUse> {
	Uses::load(dir).expect("load").of("alice", &app()).cloned()
}

#[test]
fn an_older_record_queued_later_does_not_replace_the_newer() {
	let dir = tempfile::tempdir().expect("tempdir");
	AppPasswordStore::open(dir.path())
		.expect("open")
		.add("alice", app())
		.expect("add");
	let newer_ip: IpAddr = "192.0.2.1".parse().expect("address");
	let older_ip: IpAddr = "192.0.2.2".parse().expect("address");
	let newer = record(
		"phone",
		Some(1_000),
		20_000,
		Protocol::Imaps,
		Some(newer_ip),
	);
	let older = record(
		"phone",
		Some(1_000),
		10_000,
		Protocol::Pop3s,
		Some(older_ip),
	);
	write(dir.path(), newer).expect("write");
	write(dir.path(), older).expect("write");
	let used = loaded(dir.path()).expect("recorded");
	assert_eq!(used.at, 20_000);
	assert_eq!(used.protocol, Protocol::Imaps);
	assert_eq!(used.ip, Some(newer_ip));
}

#[test]
fn a_queued_use_follows_a_rename() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", app()).expect("add");
	let queued = record("phone", Some(1_000), 10_000, Protocol::Imaps, None);
	store.rename("alice", "phone", "mobile").expect("rename");
	write(dir.path(), queued).expect("write");
	let uses = Uses::load(dir.path()).expect("load");
	assert_eq!(uses.records.len(), 1);
	assert_eq!(uses.records[0].label, "mobile");
	assert_eq!(uses.records[0].used.at, 10_000);
}

#[test]
fn a_file_with_two_records_of_a_credential_answers_with_the_newest() {
	for times in [[10_000, 20_000], [20_000, 10_000]] {
		let uses = Uses {
			since: None,
			records: times
				.map(|at| record("phone", Some(1_000), at, Protocol::Imaps, None))
				.to_vec(),
		};
		assert_eq!(uses.of("alice", &app()).map(|used| used.at), Some(20_000));
		assert!(!uses.unused("alice", &app(), 10_000 + UNUSED_AFTER_SECS));
	}
}

#[test]
fn a_queued_use_of_a_deleted_app_password_is_dropped() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", app()).expect("add");
	let queued = record("phone", Some(1_000), 10_000, Protocol::Imaps, None);
	store.remove("alice", "phone").expect("remove");
	write(dir.path(), queued).expect("write");
	assert_eq!(loaded(dir.path()), None);
}

#[test]
fn a_queued_use_does_not_pass_to_a_credential_made_in_the_same_second() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	let other = AppPassword {
		label: "tablet".to_string(),
		hash: "$argon2id$another".to_string(),
		..app()
	};
	store.add("alice", app()).expect("add");
	store.add("alice", other).expect("add");
	let queued = record("phone", Some(1_000), 10_000, Protocol::Imaps, None);
	store.remove("alice", "phone").expect("remove");
	write(dir.path(), queued).expect("write");
	assert!(Uses::load(dir.path()).expect("load").records.is_empty());
}

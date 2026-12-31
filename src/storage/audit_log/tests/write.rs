//! Writing: the file of each UTC day, the switch, failures and pruning.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use super::super::{AuditLog, MAX_LINE, install, keep, prune, scoped, warning_due};
use super::{lines, noon};
use crate::storage::lock::FileLock;

#[test]
fn each_event_is_one_line_in_the_file_of_its_utc_day() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = AuditLog::new(dir.path());
	let midnight = noon("2026-03-11") - 43_200;
	log.append(midnight - 1, "key.created", &[("key", json!("ci"))])
		.expect("before midnight");
	log.append(midnight, "key.revoked", &[("key", json!("ci"))])
		.expect("at midnight");

	let before = lines(dir.path(), "2026-03-10");
	assert_eq!(before.len(), 1);
	let event: Value = serde_json::from_str(&before[0]).expect("json");
	assert_eq!(
		event,
		json!({ "time": midnight - 1, "event": "key.created", "key": "ci" })
	);
	assert_eq!(lines(dir.path(), "2026-03-11").len(), 1);

	let mode = |path: &std::path::Path| {
		std::fs::metadata(path)
			.expect("metadata")
			.permissions()
			.mode()
			& 0o777
	};
	let folder = dir.path().join("audit");
	assert_eq!(mode(&folder), 0o700);
	assert_eq!(mode(&folder.join("2026-03-10.jsonl")), 0o600);
}

#[test]
fn nothing_is_written_unless_the_log_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	install(dir.path(), 0);
	keep("key.created", &[]);
	assert!(!dir.path().join("audit").exists());

	let _log = scoped(Some(AuditLog::new(dir.path())));
	keep("key.created", &[]);
	assert!(dir.path().join("audit").is_dir());
}

#[test]
fn a_file_that_cannot_be_written_does_not_stop_the_caller() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("audit"), b"a file where the folder goes").expect("write");
	let log = AuditLog::new(dir.path());
	assert!(log.append(noon("2026-03-10"), "key.created", &[]).is_err());
	let _log = scoped(Some(log));
	keep("key.created", &[]);
	keep("key.revoked", &[]);
}

#[test]
fn a_link_where_the_day_file_or_the_lock_goes_is_not_written_through() {
	for linked in ["audit/2026-03-10.jsonl", ".audit.lock"] {
		let dir = tempfile::tempdir().expect("tempdir");
		let target = dir.path().join("elsewhere");
		std::fs::write(&target, b"").expect("write");
		std::fs::create_dir(dir.path().join("audit")).expect("folder");
		std::os::unix::fs::symlink(&target, dir.path().join(linked)).expect("link");
		let error = AuditLog::new(dir.path())
			.append(noon("2026-03-10"), "key.created", &[])
			.expect_err("a link");
		assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{linked}");
		assert_eq!(std::fs::read(&target).expect("read"), b"", "{linked}");
	}
}

#[test]
fn a_failed_write_is_warned_about_once_a_minute() {
	let last = AtomicU64::new(0);
	assert!(warning_due(&last, 1_000));
	assert!(!warning_due(&last, 1_059));
	assert!(warning_due(&last, 1_060));
}

#[test]
fn a_long_value_is_cut_and_marked() {
	let dir = tempfile::tempdir().expect("tempdir");
	AuditLog::new(dir.path())
		.append(
			noon("2026-03-10"),
			"mail.purged",
			&[
				("message_id", json!("é".repeat(6_000))),
				("key", json!("ci")),
			],
		)
		.expect("append");
	let written = lines(dir.path(), "2026-03-10");
	assert!(written[0].len() < MAX_LINE);
	let event: Value = serde_json::from_str(&written[0]).expect("json");
	assert!(
		event["message_id"]
			.as_str()
			.expect("text")
			.ends_with("[cut]")
	);
	assert_eq!(event["key"], "ci");
}

#[test]
fn a_list_too_long_for_a_line_keeps_the_entries_that_fit_and_is_marked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let account = format!("acct-{}", "0123456789abcdef".repeat(2));
	let domains: Vec<String> = (0..300).map(|n| format!("d{n:03}.example.org")).collect();
	AuditLog::new(dir.path())
		.append(
			noon("2026-03-10"),
			"account.removal_incomplete",
			&[("account", json!(account)), ("domain", json!(domains))],
		)
		.expect("append");
	let line = lines(dir.path(), "2026-03-10").remove(0);
	assert!(line.len() < MAX_LINE);
	let event: Value = serde_json::from_str(&line).expect("json");
	assert_eq!(event["event"], "account.removal_incomplete");
	assert_eq!(event["account"], json!(account));
	let kept = event["domain"].as_array().expect("list");
	let (marker, whole) = kept.split_last().expect("entries");
	assert_eq!(marker, "[cut]");
	assert_eq!(json!(whole), json!(domains[..whole.len()]));
	// One entry more, with its quotes and comma, would not fit.
	assert!(line.len() + domains[whole.len()].len() + 3 >= MAX_LINE);
}

#[test]
fn two_writers_at_once_lose_no_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let writers: Vec<_> = ["one", "two"]
		.into_iter()
		.map(|writer| {
			let log = AuditLog::new(dir.path());
			std::thread::spawn(move || {
				for _ in 0..100 {
					log.append(noon("2026-03-10"), "key.created", &[("key", json!(writer))])
						.expect("append");
				}
			})
		})
		.collect();
	for writer in writers {
		writer.join().expect("writer");
	}
	let events: Vec<Value> = lines(dir.path(), "2026-03-10")
		.iter()
		.filter(|line| !line.is_empty())
		.map(|line| serde_json::from_str(line).expect("a whole line"))
		.collect();
	assert_eq!(events.len(), 200);
}

#[test]
fn an_unfinished_line_does_not_take_the_next_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = AuditLog::new(dir.path());
	log.append(noon("2026-03-10"), "key.created", &[])
		.expect("append");
	let file = dir.path().join("audit/2026-03-10.jsonl");
	let mut text = std::fs::read_to_string(&file).expect("read");
	text.push_str("{\"time\":");
	std::fs::write(&file, text).expect("write");
	log.append(noon("2026-03-10"), "key.revoked", &[])
		.expect("append");
	let written = lines(dir.path(), "2026-03-10");
	assert_eq!(written.len(), 3);
	assert!(written[2].contains("key.revoked"));
}

#[test]
fn pruning_removes_the_whole_days_before_the_window() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = AuditLog::new(dir.path());
	for day in ["2026-03-10", "2026-03-11", "2026-04-10"] {
		log.append(noon(day), "key.created", &[]).expect("append");
	}
	let folder = dir.path().join("audit");
	std::fs::write(folder.join("notes.txt"), b"mine").expect("write");

	// 30 days before 2026-04-10 is 2026-03-11.
	assert_eq!(prune(dir.path(), 30, noon("2026-04-10")).expect("prune"), 1);
	assert!(!folder.join("2026-03-10.jsonl").exists());
	assert!(folder.join("2026-03-11.jsonl").exists());

	assert_eq!(prune(dir.path(), 0, noon("2026-04-10")).expect("prune"), 2);
	assert!(folder.join("notes.txt").exists());
}

/// A write that waits for the lock of the log does not hold the worker it runs
/// on: another task of that runtime goes on while it waits, and the line is in
/// the file when the call returns.
#[test]
fn a_write_that_waits_for_its_lock_leaves_the_runtime_free() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = super::super::lock_path(dir.path());
	let (held_tx, held_rx) = std::sync::mpsc::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
	let holder = std::thread::spawn(move || {
		let _lock = FileLock::acquire(&path).expect("hold the lock of the log");
		held_tx.send(()).expect("signal");
		let _ = release_rx.recv();
	});
	held_rx.recv().expect("the lock is held");

	let rt = tokio::runtime::Builder::new_multi_thread()
		.worker_threads(1)
		.enable_all()
		.build()
		.expect("runtime");
	let log = AuditLog::new(dir.path());
	let done = Arc::new(AtomicBool::new(false));
	let flag = Arc::clone(&done);
	let writer = rt.spawn(async move {
		let _scope = scoped(Some(log));
		keep("key.created", &[]);
		flag.store(true, Ordering::SeqCst);
	});
	rt.block_on(async { tokio::time::sleep(Duration::from_millis(100)).await });
	assert!(!done.load(Ordering::SeqCst), "the write waits for the lock");

	release_tx.send(()).expect("release");
	holder.join().expect("holder");
	rt.block_on(writer).expect("writer");

	assert!(done.load(Ordering::SeqCst));
	let folder = dir.path().join("audit");
	let written: String = std::fs::read_dir(&folder)
		.expect("folder")
		.map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
		.collect();
	assert!(written.contains("key.created"));
}

/// A log whose lock stays held past the bound loses the event, and the caller
/// returns without hanging: nothing is appended.
#[test]
fn an_event_whose_lock_stays_held_is_dropped_and_the_caller_returns() {
	let dir = tempfile::tempdir().expect("tempdir");
	let _held =
		FileLock::acquire(&super::super::lock_path(dir.path())).expect("hold the lock of the log");
	let _log = scoped(Some(AuditLog::new(dir.path())));
	keep("key.created", &[("tenant", json!("one"))]);
	// The folder is made before the lock is waited for; no file gets a line.
	let files = std::fs::read_dir(dir.path().join("audit"))
		.map(|entries| entries.count())
		.unwrap_or(0);
	assert_eq!(files, 0, "no line is appended");
}

#[test]
fn an_event_is_kept_when_its_data_directory_does_not_exist_yet() {
	let dir = tempfile::tempdir().expect("tempdir");
	let fresh = dir.path().join("fresh");
	let at = noon("2026-03-11");
	AuditLog::new(&fresh)
		.append(at, "key.created", &[])
		.expect("the first event of a new data directory");
	assert_eq!(lines(&fresh, "2026-03-11").len(), 1);
}

#[test]
fn a_record_that_fills_a_line_is_kept_whole_and_one_byte_more_is_cut() {
	let day = "2026-03-10";
	let written = |length: usize| {
		let dir = tempfile::tempdir().expect("tempdir");
		AuditLog::new(dir.path())
			.append(
				noon(day),
				"mail.purged",
				&[("key", json!("k".repeat(length)))],
			)
			.expect("append");
		lines(dir.path(), day).remove(0)
	};
	// The newline is the last byte of the limit.
	let fits = MAX_LINE - 1 - written(0).len();
	let whole = written(fits);
	assert_eq!(whole.len() + 1, MAX_LINE);
	assert!(!whole.contains("[cut]"));
	let cut = written(fits + 1);
	assert!(cut.len() < MAX_LINE);
	assert!(cut.contains("[cut]"));
}

#[test]
fn a_prune_beside_a_writer_loses_nothing_of_today() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = AuditLog::new(dir.path());
	let today = noon("2026-04-10");
	let writing = Arc::new(AtomicBool::new(true));
	let writer = {
		let (log, writing) = (log.clone(), Arc::clone(&writing));
		std::thread::spawn(move || {
			for _ in 0..200 {
				log.append(today, "today", &[]).expect("append");
			}
			writing.store(false, Ordering::SeqCst);
		})
	};
	while writing.load(Ordering::SeqCst) {
		log.append(noon("2026-01-01"), "old", &[]).expect("append");
		prune(dir.path(), 30, today).expect("prune");
	}
	writer.join().expect("writer");
	assert_eq!(lines(dir.path(), "2026-04-10").len(), 200);
}

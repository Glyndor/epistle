//! The record of what was sent: who reaches it, what a restart, a damaged file
//! and a shutdown leave of it, and the address the alarms go to.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use tower::ServiceExt;

use super::super::record::{save, state_path};
use super::super::scheduler::{scan_account_until, scan_all, spawn};
use super::super::{PER_DAY, State, owner_of};
use super::{OWNER, account, at, deliver_into, event, keys, put, scan, sink};
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::shutdown::Drain;
use crate::smtp::session::AcceptedMessage;
use crate::storage::lock::FileLock;
use crate::test_support::fixtures;

fn one(uid: &str, start: &str) -> String {
	event(uid, start, None, "TRIGGER:-PT15M")
}

fn store(dir: &Path, accounts: Vec<crate::config::Account>) -> Arc<AccountStore> {
	let store = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		HashMap::new(),
		accounts,
	);
	Arc::new(store.expect("store"))
}

fn declared(name: &str, addresses: &[&str]) -> crate::config::Account {
	crate::config::Account {
		send: None,
		receive: None,
		display_name: None,
		name: name.to_string(),
		addresses: addresses.iter().map(ToString::to_string).collect(),
		password_hash: Some(crate::smtp::auth::hash_password(fixtures::password()).expect("hash")),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	}
}

#[tokio::test]
async fn a_client_reaches_a_file_of_its_own_and_not_the_record() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_dav");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	let sent = sink();
	scan(&root, "r_dav", "20300101T094500Z", false, &sent);
	let kept = fs::read(state_path(&root)).expect("record");

	let store = store(data.path(), vec![declared("r_dav", &[OWNER])]);
	let app = crate::webdav::router(store.handle(), data.path().to_path_buf());
	let credentials =
		base64::engine::general_purpose::STANDARD.encode(format!("r_dav:{}", fixtures::password()));
	let request = |method: &str, body: &'static str| {
		let request = Request::builder()
			.method(method)
			.uri("/alarms-sent.json")
			.header(header::AUTHORIZATION, format!("Basic {credentials}"))
			.body(Body::from(body))
			.expect("request");
		app.clone().oneshot(request)
	};
	let status = request("PUT", "mine").await.expect("PUT").status();
	assert_eq!(status, StatusCode::CREATED);
	assert_eq!(
		fs::read_to_string(root.join("dav").join("alarms-sent.json")).expect("the client's"),
		"mine"
	);
	assert_eq!(fs::read(state_path(&root)).expect("record"), kept);
	let status = request("DELETE", "").await.expect("DELETE").status();
	assert_eq!(status, StatusCode::NO_CONTENT);
	assert_eq!(fs::read(state_path(&root)).expect("record"), kept);
	scan(&root, "r_dav", "20300101T094600Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn the_count_of_the_day_is_read_back_after_a_restart() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_count");
	for index in 0..PER_DAY {
		put(
			&root,
			&format!("{index}.ics"),
			&one(&format!("e{index}"), "20300101T100000Z"),
		);
	}
	let sent = sink();
	scan(&root, "r_count", "20300101T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), PER_DAY);
	put(&root, "late.ics", &one("late", "20300101T120000Z"));
	// Nothing is kept in the process: this is what a restart reads.
	scan(&root, "r_count", "20300101T114500Z", true, &sent);
	assert_eq!(sent.borrow().len(), PER_DAY);
	put(&root, "next.ics", &one("next", "20300102T100000Z"));
	scan(&root, "r_count", "20300102T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), PER_DAY + 1);
}

#[test]
fn a_damaged_record_is_replaced_and_what_was_due_is_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_damaged");
	// Due within the hour, so only the lost record keeps it from going out.
	put(&root, "due.ics", &one("due", "20300101T100000Z"));
	put(&root, "later.ics", &one("later", "20300101T120000Z"));
	fs::write(state_path(&root), "not json").expect("damaged record");
	let sent = sink();
	scan(&root, "r_damaged", "20300101T095000Z", false, &sent);
	assert!(sent.borrow().is_empty());
	assert_eq!(keys(&root), 1);
	scan(&root, "r_damaged", "20300101T114500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_damaged_record_with_nothing_due_is_still_replaced() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_empty");
	fs::write(state_path(&root), "not json").expect("damaged record");
	scan(&root, "r_empty", "20300101T095000Z", false, &sink());
	assert_eq!(keys(&root), 0);
}

#[test]
fn a_record_that_cannot_be_read_sends_nothing() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_unread");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	fs::create_dir(state_path(&root)).expect("a folder in its place");
	let sent = sink();
	scan(&root, "r_unread", "20300101T094500Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

#[cfg(unix)]
#[test]
fn an_alarm_goes_out_once_while_the_record_cannot_be_written() {
	use std::os::unix::fs::PermissionsExt;
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_full");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).expect("closed");
	let sent = sink();
	for minute in 45..51 {
		let now = format!("20300101T09{minute}00Z");
		scan(&root, "r_full", &now, false, &sent);
	}
	fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("open");
	assert_eq!(sent.borrow().len(), 1);
	// The first scan that can write does, and sends nothing again.
	scan(&root, "r_full", "20300101T095100Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn a_write_that_fails_leaves_no_temporary_file() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_temp");
	fs::create_dir(state_path(&root)).expect("a folder in its place");
	save(&state_path(&root), &State::default()).expect_err("no file over a folder");
	let left = fs::read_dir(&root)
		.expect("dir")
		.filter(|entry| {
			let name = entry.as_ref().expect("entry").file_name();
			name.to_string_lossy().ends_with(".tmp")
		})
		.count();
	assert_eq!(left, 0);
}

#[test]
fn a_clock_moved_back_keeps_the_count_of_the_later_day() {
	let mut state = State::default();
	for _ in 0..PER_DAY {
		state.charge_day(10);
	}
	assert!(!state.room_in_day(9));
	state.charge_day(9);
	assert!(!state.room_in_day(10));
	assert!(state.room_in_day(11));
}

#[test]
fn a_trigger_too_long_to_add_leaves_the_other_alarms_alone() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_long");
	let long = "TRIGGER:PT9223372036854775807S";
	put(
		&root,
		"a.ics",
		&event("long", "20300101T100000Z", None, long),
	);
	put(&root, "b.ics", &one("good", "20300101T100000Z"));
	let sent = sink();
	scan(&root, "r_long", "20300101T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

/// The loop dropped in the middle of a scan ends the scan with it: the alarm
/// after the one being delivered does not go out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_loop_ends_the_scan_it_started() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_drop");
	// The loop reads the real clock: both alarms are due five minutes ago.
	let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
	let start = stamp(now.as_secs() as i64 + 600);
	put(&root, "one.ics", &one("one", &start));
	put(&root, "two.ics", &one("two", &start));
	let delivered = Arc::new(AtomicUsize::new(0));
	let count = delivered.clone();
	let (reached, first) = mpsc::channel();
	let (go, release) = mpsc::channel::<()>();
	let release = Mutex::new(release);
	let handle = spawn(
		data.path().to_path_buf(),
		Drain::new(),
		Arc::new(|_: &str| true),
		Arc::new(|_: &str| None),
		Arc::new(|_: &str| Some(OWNER.to_string())),
		Arc::new(move |_: AcceptedMessage| {
			count.fetch_add(1, Ordering::SeqCst);
			let _ = reached.send(());
			// Returns once `go` is dropped.
			let _ = release.lock().expect("release").recv();
			Ok(())
		}),
	);
	let wait = Duration::from_secs(10);
	first.recv_timeout(wait).expect("a delivery under way");
	handle.abort();
	assert!(handle.await.expect_err("aborted").is_cancelled());
	drop(go);
	// The scan holds this lock until it ends.
	let lock = data.path().join(".alarms.lock");
	tokio::time::timeout(wait, async {
		while FileLock::try_acquire(&lock).expect("lock").is_none() {
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("the scan ends");
	assert_eq!(delivered.load(Ordering::SeqCst), 1);
}

/// `secs` since the epoch as an iCalendar UTC time.
fn stamp(secs: i64) -> String {
	let (year, month, day) = crate::webdav::rrule::civil_from_secs(secs);
	let rem = secs.rem_euclid(86_400);
	let (hour, minute, second) = (rem / 3600, rem % 3600 / 60, rem % 60);
	format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// A shutdown that starts while the objects are read ends the scan there: the
/// reading that follows would have recorded the alarm that is too late.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_the_reading_ends_the_scan() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_stop");
	put(&root, "old.ics", &one("old", "20300101T060000Z"));
	put(&root, "due.ics", &one("due", "20300101T100000Z"));
	let stop = Arc::new(AtomicBool::new(false));
	let mut paused = crate::pause::hold("alarms_objects_read", "r_stop");
	let (scanning, flag) = (root.clone(), stop.clone());
	let running = std::thread::spawn(move || {
		let sent = sink();
		scan_account_until(
			&scanning,
			"r_stop",
			at("20300101T094500Z"),
			&|_| Some(OWNER.to_string()),
			true,
			&deliver_into(&sent),
			&flag,
		);
		sent.borrow().len()
	});
	assert!(paused.reached().await, "the scan read the objects");
	stop.store(true, Ordering::Relaxed);
	drop(paused);
	assert_eq!(running.join().expect("thread"), 0);
	assert!(!state_path(&root).exists());
}

#[test]
fn the_alarms_go_to_the_first_declared_address() {
	let data = tempfile::tempdir().expect("tempdir");
	let store = store(
		data.path(),
		vec![declared("r_two", &["zoe@example.org", "ann@example.org"])],
	);
	store
		.add(DynamicAccount {
			name: "r-added".to_string(),
			addresses: vec!["yan@example.org".to_string(), "bo@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add");
	assert_eq!(
		owner_of(&store, "r_two").as_deref(),
		Some("zoe@example.org")
	);
	assert_eq!(
		owner_of(&store, "r-added").as_deref(),
		Some("yan@example.org")
	);
	assert_eq!(owner_of(&store, "r_nobody"), None);
	let root = account(data.path(), "r_two");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	let sent = sink();
	scan_all(
		data.path(),
		at("20300101T094500Z"),
		&|name| name == "r_two",
		&|name| owner_of(&store, name),
		&deliver_into(&sent),
	);
	assert_eq!(sent.borrow()[0].recipients, ["zoe@example.org"]);
}

/// The address the scan began with may be another person's by the time of a
/// delivery: the title of the event is not sent to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_that_changes_during_a_scan_gets_nothing() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_moved");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	let address = Arc::new(Mutex::new("first@example.org".to_string()));
	let mut paused = crate::pause::hold("alarms_objects_read", "r_moved");
	let (scanning, held) = (root.clone(), address.clone());
	let running = std::thread::spawn(move || {
		let sent = sink();
		scan_account_until(
			&scanning,
			"r_moved",
			at("20300101T094500Z"),
			&|_| Some(held.lock().expect("address").clone()),
			false,
			&deliver_into(&sent),
			&AtomicBool::new(false),
		);
		sent.borrow().len()
	});
	assert!(paused.reached().await, "the scan read the objects");
	*address.lock().expect("address") = "second@example.org".to_string();
	drop(paused);
	assert_eq!(running.join().expect("thread"), 0);
	assert!(!state_path(&root).exists(), "the alarm is not recorded");
}

/// An account without an identifier whose name goes to another takes nothing
/// of the record kept in the process for the first.
#[test]
fn a_record_in_memory_does_not_pass_to_a_new_account_without_identifier() {
	use std::os::unix::fs::PermissionsExt;

	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_unmarked");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	let sent = sink();
	let look = |minute: &str| {
		scan_all(
			data.path(),
			at(minute),
			&|name| name == "r_unmarked",
			&|_| Some(OWNER.to_string()),
			&deliver_into(&sent),
		);
	};
	fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).expect("closed");
	look("20300101T094500Z");
	look("20300101T094600Z");
	assert_eq!(sent.borrow().len(), 1, "the record is kept in the process");
	assert!(!state_path(&root).exists());
	// Set aside, not removed, so that its inode cannot be taken again.
	fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("open");
	fs::rename(&root, data.path().join("removed")).expect("removed");
	let root = account(data.path(), "r_unmarked");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	look("20300101T094700Z");
	assert_eq!(sent.borrow().len(), 2, "the new account gets its own alarm");
	assert_eq!(keys(&root), 1);
}

/// The record left in the folder by another holder of the name is none for the
/// one there now; its own, also one written before it had an identifier, is
/// read.
#[test]
fn a_record_is_read_by_the_holder_it_was_written_for() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "r_owned");
	put(&root, "one.ics", &one("one", "20300101T100000Z"));
	let hold_by = |id: crate::directory_store::AccountId| {
		fs::write(root.join("account.id"), format!("{id}\n")).expect("marker");
	};
	let sent = sink();
	let look = |minute: &str| scan(&root, "r_owned", minute, false, &sent);
	look("20300101T094500Z");
	// The identifier is marked after the record was written for the folder.
	hold_by(crate::directory_store::AccountId::new());
	look("20300101T094600Z");
	assert_eq!(sent.borrow().len(), 1, "the change of form loses nothing");
	// The name is now another account's, with the record of the former one.
	let kept = fs::read(state_path(&root)).expect("record");
	let mut kept: serde_json::Value = serde_json::from_slice(&kept).expect("json");
	kept["holder"] = crate::directory_store::AccountId::new().to_string().into();
	kept["count"] = PER_DAY.into();
	kept["day"] = (at("20300101T094700Z") / 86_400).into();
	fs::write(state_path(&root), kept.to_string()).expect("record");
	look("20300101T094700Z");
	assert_eq!(sent.borrow().len(), 2, "neither its keys nor its count");
	look("20300101T094800Z");
	assert_eq!(sent.borrow().len(), 2, "its own record is read");
}

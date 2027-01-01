//! Alarm emails, with fixed clocks. Each test uses its own account name, since
//! the daily count and the first look are kept for the whole process.

mod collections;
mod delivery;
mod late;
mod record;
mod recurrence;

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::record::{load, save, state_path};
use super::scheduler::{scan_account, scan_account_until, scan_all, spawn};
use crate::shutdown::Drain;
use crate::smtp::session::AcceptedMessage;
use crate::webdav::rrule;

const OWNER: &str = "owner@example.org";
const ATTENDEE: &str = "bob@example.org";

fn at(value: &str) -> i64 {
	rrule::parse_datetime(value).expect("a UTC time")
}

/// A new account `name` under a temporary data directory, with its calendar.
fn account(data: &Path, name: &str) -> PathBuf {
	let root = data.join("accounts").join(name);
	fs::create_dir_all(root.join("dav").join("calendar")).expect("calendar");
	root
}

fn put(root: &Path, file: &str, ics: &str) {
	fs::write(root.join("dav").join("calendar").join(file), ics).expect("object");
}

/// One event starting at `start`, with an email alarm at `trigger`.
fn event(uid: &str, start: &str, rule: Option<&str>, trigger: &str) -> String {
	let rule = rule
		.map(|rule| format!("RRULE:{rule}\r\n"))
		.unwrap_or_default();
	format!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
		 DTSTAMP:20300101T000000Z\r\nDTSTART:{start}\r\nSUMMARY:Standup\r\n\
		 ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:{ATTENDEE}\r\n{rule}\
		 BEGIN:VALARM\r\nACTION:EMAIL\r\n{trigger}\r\nEND:VALARM\r\nEND:VEVENT\r\n\
		 END:VCALENDAR\r\n"
	)
}

fn sink() -> RefCell<Vec<AcceptedMessage>> {
	RefCell::new(Vec::new())
}

fn deliver_into(
	sent: &RefCell<Vec<AcceptedMessage>>,
) -> impl Fn(AcceptedMessage) -> Result<(), String> + '_ {
	move |message| {
		sent.borrow_mut().push(message);
		Ok(())
	}
}

fn scan(root: &Path, name: &str, now: &str, first: bool, sent: &RefCell<Vec<AcceptedMessage>>) {
	scan_account(root, name, at(now), OWNER, first, &deliver_into(sent));
}

fn keys(root: &Path) -> usize {
	load(&state_path(root)).expect("a state").sent.len()
}

#[test]
fn an_alarm_is_sent_once_to_the_owner_and_its_key_is_kept() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a1");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a1", "20300101T094500Z", true, &sent);
	let sent = sent.into_inner();
	assert_eq!(sent.len(), 1);
	assert_eq!(sent[0].recipients, [OWNER]);
	assert_eq!(keys(&root), 1);
	let text = String::from_utf8_lossy(&sent[0].data).into_owned();
	assert!(text.contains("Reminder: Standup"), "{text}");
	assert!(text.contains("Auto-Submitted: auto-generated"), "{text}");
}

#[test]
fn the_same_clock_twice_sends_one_email() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a2");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a2", "20300101T094500Z", true, &sent);
	scan(&root, "a2", "20300101T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_restart_at_a_later_minute_sends_nothing_more() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a3");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a3", "20300101T094500Z", true, &sent);
	// A restart reads the state from disk again.
	let reloaded = load(&state_path(&root)).expect("state");
	assert_eq!(reloaded.sent.len(), 1);
	scan(&root, "a3", "20300101T094600Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn each_occurrence_of_a_recurring_event_is_sent_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a4");
	put(
		&root,
		"series.ics",
		&event(
			"series",
			"20300101T100000Z",
			Some("FREQ=DAILY;COUNT=2"),
			"TRIGGER:-PT15M",
		),
	);
	let sent = sink();
	scan(&root, "a4", "20300101T094500Z", true, &sent);
	scan(&root, "a4", "20300102T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
	// The first occurrence is past, so only the second is still kept.
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_alarm_two_hours_late_at_the_first_look_is_recorded_and_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a5");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a5", "20300101T120000Z", true, &sent);
	assert!(sent.borrow().is_empty());
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_occurrence_more_than_an_hour_past_its_start_is_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a6");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a6", "20300101T113000Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

#[test]
fn the_201st_alarm_of_the_day_is_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a8");
	let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
	for index in 0..201 {
		ics.push_str(&format!(
			"BEGIN:VEVENT\r\nUID:e{index}\r\nDTSTART:20300101T100000Z\r\nSUMMARY:Standup\r\n\
			 BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n"
		));
	}
	ics.push_str("END:VCALENDAR\r\n");
	put(&root, "many.ics", &ics);
	let sent = sink();
	scan(&root, "a8", "20300101T094500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 200);
}

#[test]
fn a_refused_delivery_leaves_the_alarm_for_the_next_scan() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a9");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let refuse = Cell::new(true);
	let sent = sink();
	let deliver = |message: AcceptedMessage| {
		if refuse.replace(false) {
			return Err("mailbox full".to_string());
		}
		sent.borrow_mut().push(message);
		Ok(())
	};
	scan_account(&root, "a9", at("20300101T094500Z"), OWNER, true, &deliver);
	assert_eq!(keys(&root), 0);
	scan_account(&root, "a9", at("20300101T094600Z"), OWNER, false, &deliver);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_attendee_never_receives_an_alarm() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a10");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a10", "20300101T094500Z", true, &sent);
	for message in sent.borrow().iter() {
		assert_eq!(message.recipients, [OWNER]);
	}
}

#[test]
fn a_setting_that_is_off_sends_no_email_and_writes_no_state() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a11");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan_all(
		data.path(),
		at("20300101T094500Z"),
		&|_| false,
		&|_| Some(OWNER.to_string()),
		&deliver_into(&sent),
	);
	assert!(sent.borrow().is_empty());
	assert!(!state_path(&root).exists());
}

#[tokio::test]
async fn the_loop_stops_within_two_seconds_of_shutdown() {
	let data = tempfile::tempdir().expect("tempdir");
	let drain = Drain::new();
	let handle = spawn(
		data.path().to_path_buf(),
		Arc::clone(&drain),
		Arc::new(|_: &str| false),
		Arc::new(|_: &str| None),
		Arc::new(|_: &str| None::<String>),
		Arc::new(|_: AcceptedMessage| Ok(())),
	);
	drain.begin();
	tokio::time::timeout(Duration::from_secs(2), handle)
		.await
		.expect("the loop stops within 2 seconds")
		.expect("no panic");
}

#[test]
fn a_state_file_is_private_and_leaves_no_temporary_file() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a20");
	let path = state_path(&root);
	let mut state = super::State::default();
	state.sent_mut().insert("key-one".to_string(), 100);
	save(&path, &state).expect("save");
	assert_eq!(load(&path).expect("load"), state);
	let names: Vec<String> = fs::read_dir(path.parent().expect("account"))
		.expect("dir")
		.map(|entry| {
			entry
				.expect("entry")
				.file_name()
				.to_string_lossy()
				.into_owned()
		})
		.filter(|name| name.starts_with("alarms-sent"))
		.collect();
	assert_eq!(names, vec!["alarms-sent.json".to_string()]);
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
		assert_eq!(mode, 0o600);
	}
}

#[test]
fn two_writers_never_leave_a_reader_a_mixed_file() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a21");
	let path = state_path(&root);
	let mut first = super::State::default();
	first.sent_mut().insert("first".to_string(), 1);
	let mut second = super::State::default();
	second.sent_mut().insert("second".to_string(), 2);
	save(&path, &first).expect("seed");
	std::thread::scope(|scope| {
		for state in [&first, &second] {
			let path = path.clone();
			scope.spawn(move || {
				for _ in 0..300 {
					save(&path, state).expect("save");
				}
			});
		}
		for _ in 0..600 {
			let seen = load(&path).expect("a whole file");
			assert!(seen == first || seen == second, "a mixed state: {seen:?}");
		}
	});
}

#[test]
fn a_stale_alarm_two_hours_late_at_the_first_look_is_recorded_and_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_stale");
	put(
		&root,
		"stale.ics",
		&event("stale", "20300101T100000Z", None, "TRIGGER:-PT2H"),
	);
	let sent = sink();
	scan(&root, "a_stale", "20300101T093000Z", true, &sent);
	assert!(sent.borrow().is_empty());
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_excluded_occurrence_is_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "an_excluded");
	let ics = event(
		"excluded",
		"20300101T100000Z",
		Some("FREQ=DAILY;COUNT=3"),
		"TRIGGER:-PT15M",
	)
	.replace("END:VEVENT", "EXDATE:20300102T100000Z\r\nEND:VEVENT");
	put(&root, "excluded.ics", &ics);
	let sent = sink();
	scan(&root, "an_excluded", "20300102T094500Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

#[test]
fn a_cancelled_event_is_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_cancelled");
	let ics = event("cancelled", "20300101T100000Z", None, "TRIGGER:-PT15M")
		.replace("END:VEVENT", "STATUS:CANCELLED\r\nEND:VEVENT");
	put(&root, "cancelled.ics", &ics);
	let sent = sink();
	scan(&root, "a_cancelled", "20300101T095500Z", true, &sent);
	assert!(sent.borrow().is_empty());
}

#[test]
fn an_occurrence_moved_by_an_override_is_sent_once_at_its_new_time() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_moved");
	let ics = concat!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
		"BEGIN:VEVENT\r\nUID:moved\r\nDTSTAMP:20300101T000000Z\r\n",
		"DTSTART:20300101T100000Z\r\nSUMMARY:Standup\r\n",
		"ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.org\r\n",
		"RRULE:FREQ=DAILY;COUNT=2\r\n",
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
		"END:VEVENT\r\n",
		"BEGIN:VEVENT\r\nUID:moved\r\nDTSTAMP:20300101T000000Z\r\n",
		"RECURRENCE-ID:20300102T100000Z\r\nDTSTART:20300102T140000Z\r\n",
		"SUMMARY:Standup\r\n",
		"ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.org\r\n",
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
		"END:VEVENT\r\nEND:VCALENDAR\r\n",
	);
	put(&root, "moved.ics", ics);
	let sent = sink();
	scan(&root, "a_moved", "20300102T094500Z", false, &sent);
	assert!(sent.borrow().is_empty());
	scan(&root, "a_moved", "20300102T134500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_daily_zoned_alarm_keeps_its_wall_clock_time_across_daylight_saving() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_zoned");
	let zone = concat!(
		"BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\n",
		"BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n",
		"RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n",
		"TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\n",
		"BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\n",
		"RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n",
		"TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nEND:DAYLIGHT\r\n",
		"END:VTIMEZONE\r\n",
	);
	let ics = event(
		"zoned",
		"20260326T090000",
		Some("FREQ=DAILY"),
		"TRIGGER:-PT15M",
	)
	.replace(
		"DTSTART:20260326T090000",
		"DTSTART;TZID=Custom/Zone:20260326T090000",
	)
	.replace("BEGIN:VEVENT", &format!("{zone}BEGIN:VEVENT"));
	put(&root, "zoned.ics", &ics);
	let sent = sink();
	scan(&root, "a_zoned", "20260330T065000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn an_alarm_in_a_marked_collection_under_dav_is_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_marked");
	let work = root.join("dav").join("work");
	fs::create_dir_all(&work).expect("collection");
	fs::write(work.join(crate::webdav::caldav::MARKER), b"").expect("marker");
	fs::write(
		work.join("standup.ics"),
		event("marked", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("object");
	let sent = sink();
	scan(&root, "a_marked", "20300101T095500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_stop_during_a_scan_ends_it_before_the_next_delivery() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_stop");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	put(
		&root,
		"two.ics",
		&event("two", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let stop = AtomicBool::new(false);
	let delivered = Cell::new(0);
	let deliver = |_: AcceptedMessage| {
		delivered.set(delivered.get() + 1);
		stop.store(true, Ordering::Relaxed);
		Ok(())
	};
	scan_account_until(
		&root,
		"a_stop",
		at("20300101T095500Z"),
		&|_| Some(OWNER.to_string()),
		false,
		&deliver,
		&stop,
	);
	assert_eq!(delivered.get(), 1);
}

/// A name that is taken by another holder while a scan waits at its reading of
/// the objects sends nothing and writes no alarm state for the earlier holder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_re_held_during_a_scan_sends_nothing_and_writes_no_state() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_rehold_state");
	let hold_by = |id: crate::directory_store::AccountId| {
		fs::write(root.join("account.id"), format!("{id}\n")).expect("marker");
	};
	hold_by(crate::directory_store::AccountId::new());
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let mut paused = crate::pause::hold("alarms_objects_read", "a_rehold_state");
	let scanning = root.clone();
	let first = std::thread::spawn(move || {
		let sent = sink();
		scan(
			&scanning,
			"a_rehold_state",
			"20300101T094500Z",
			false,
			&sent,
		);
		sent.borrow().len()
	});
	assert!(
		paused.reached().await,
		"the scan reached the reading of the objects"
	);
	hold_by(crate::directory_store::AccountId::new());
	drop(paused);
	assert_eq!(first.join().expect("thread"), 0, "nothing is delivered");
	assert!(
		!state_path(&root).exists(),
		"no alarm state is written for the earlier holder"
	);
}

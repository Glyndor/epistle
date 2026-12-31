//! Alarms across the calendar collections of one account. Each test uses its own
//! account name, as the parent module does.

use std::fs;
use std::path::Path;

use super::{account, event, keys, put, scan, sink};
use crate::webdav::caldav::MARKER;

#[test]
fn a_symlinked_collection_under_dav_is_not_read() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_link");
	let outside = data.path().join("outside");
	fs::create_dir_all(&outside).expect("outside");
	fs::write(outside.join(MARKER), b"").expect("marker");
	fs::write(
		outside.join("secret.ics"),
		event("outside", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("object");
	std::os::unix::fs::symlink(&outside, root.join("dav").join("linked")).expect("symlink");
	let sent = sink();
	scan(&root, "a_link", "20300101T095500Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

#[test]
fn the_same_uid_in_two_collections_is_sent_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_twin");
	put(
		&root,
		"one.ics",
		&event("twin", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let work = root.join("dav").join("work");
	fs::create_dir_all(&work).expect("collection");
	fs::write(work.join(MARKER), b"").expect("marker");
	fs::write(
		work.join("copy.ics"),
		event("twin", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("object");
	let sent = sink();
	scan(&root, "a_twin", "20300101T095500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn a_symlinked_calendar_collection_is_not_read() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_calendar_link");
	let outside = data.path().join("outside");
	fs::create_dir_all(&outside).expect("outside");
	fs::write(
		outside.join("secret.ics"),
		event("outside", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("object");
	let calendar = root.join("dav").join("calendar");
	fs::remove_dir(&calendar).expect("calendar");
	std::os::unix::fs::symlink(&outside, &calendar).expect("symlink");
	let sent = sink();
	scan(&root, "a_calendar_link", "20300101T095500Z", false, &sent);
	assert!(sent.borrow().is_empty());
	assert_eq!(keys(&root), 0);
}

/// A daily series in `dav/calendar`, and a collection `dav/work` holding `moved`.
fn series_and_work(root: &Path, moved: &str) {
	put(
		root,
		"series.ics",
		&event(
			"split",
			"20300101T100000Z",
			Some("FREQ=DAILY"),
			"TRIGGER:-PT15M",
		),
	);
	let work = root.join("dav").join("work");
	fs::create_dir_all(&work).expect("collection");
	fs::write(work.join(MARKER), b"").expect("marker");
	fs::write(work.join("moved.ics"), moved).expect("object");
}

/// An override of the second occurrence of the series `split`, moved to 13:00,
/// with `status` as its status line (empty: none).
fn override_ics(status: &str) -> String {
	format!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:split\r\n\
		 DTSTAMP:20300101T000000Z\r\nRECURRENCE-ID:20300102T100000Z\r\n\
		 DTSTART:20300102T130000Z\r\nSUMMARY:Moved\r\n{status}\
		 BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n\
		 END:VEVENT\r\nEND:VCALENDAR\r\n"
	)
}

/// An override in one collection silences the occurrence of a series kept in
/// another, and the alarm is sent once, at the moved time.
#[test]
fn an_override_in_another_collection_silences_the_series_occurrence() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_split");
	series_and_work(&root, &override_ics(""));
	let sent = sink();
	scan(&root, "a_split", "20300102T094500Z", false, &sent);
	assert!(
		sent.borrow().is_empty(),
		"the occurrence moved by the override must not be sent at its old time"
	);
	scan(&root, "a_split", "20300102T124500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

/// A cancelled override in another collection silences the occurrence it moves:
/// no alarm is sent for it at either time.
#[test]
fn a_cancelled_override_in_another_collection_silences_the_occurrence() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_split_cancelled");
	series_and_work(&root, &override_ics("STATUS:CANCELLED\r\n"));
	let sent = sink();
	scan(&root, "a_split_cancelled", "20300102T094500Z", false, &sent);
	scan(&root, "a_split_cancelled", "20300102T124500Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

/// A `dav` that is itself a link leads outside the account: nothing reached
/// through it is read, neither a `calendar` nor a marked collection.
#[test]
fn a_symlinked_dav_is_not_read() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = data.path().join("accounts").join("a_dav_link");
	fs::create_dir_all(&root).expect("account");
	let outside = data.path().join("outside");
	fs::create_dir_all(outside.join("calendar")).expect("outside calendar");
	fs::write(
		outside.join("calendar").join("secret.ics"),
		event("outside", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("object");
	let work = outside.join("work");
	fs::create_dir_all(&work).expect("outside collection");
	fs::write(work.join(MARKER), b"").expect("marker");
	fs::write(
		work.join("secret.ics"),
		event("marked", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	)
	.expect("object");
	std::os::unix::fs::symlink(&outside, root.join("dav")).expect("symlink");
	let sent = sink();
	scan(&root, "a_dav_link", "20300101T095500Z", false, &sent);
	assert!(sent.borrow().is_empty());
}

/// One scan of `root` at `now`, returning how many alarms it sent.
fn scan_count(root: &Path, name: &str, now: &str) -> usize {
	let sent = sink();
	scan(root, name, now, false, &sent);
	sent.borrow().len()
}

/// An override deleted while a scan is between reading the objects and judging
/// them is judged as it was read: that scan still silences the occurrence, and
/// the next scan, without the override, sends the series alarm at series time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_override_deleted_between_the_reads_leaves_the_series_alarm_for_the_next_scan() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_split_deleted");
	series_and_work(&root, &override_ics(""));
	let mut paused = crate::pause::hold("alarms_objects_read", "a_split_deleted");
	let scanning = root.clone();
	let first =
		std::thread::spawn(move || scan_count(&scanning, "a_split_deleted", "20300102T095000Z"));
	assert!(
		paused.reached().await,
		"the scan reached the reading of the objects"
	);
	fs::remove_file(root.join("dav").join("work").join("moved.ics")).expect("delete override");
	drop(paused);
	assert_eq!(
		first.join().expect("thread"),
		0,
		"the override read by the scan silences its occurrence"
	);
	assert_eq!(scan_count(&root, "a_split_deleted", "20300102T095000Z"), 1);
}

/// A name that passes to another account while a scan holds its objects gets
/// no alarm of what was read for the earlier holder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_replaced_during_a_scan_gets_no_alarm_of_the_earlier_one() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_replaced");
	let hold_by = |id: crate::directory_store::AccountId| {
		fs::write(root.join("account.id"), format!("{id}\n")).expect("marker");
	};
	hold_by(crate::directory_store::AccountId::new());
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let mut paused = crate::pause::hold("alarms_objects_read", "a_replaced");
	let scanning = root.clone();
	let first = std::thread::spawn(move || scan_count(&scanning, "a_replaced", "20300101T094500Z"));
	assert!(
		paused.reached().await,
		"the scan reached the reading of the objects"
	);
	hold_by(crate::directory_store::AccountId::new());
	drop(paused);
	assert_eq!(first.join().expect("thread"), 0);
}

/// An override added while a scan is between reading the objects and judging
/// them is not seen by that scan: the series alarm is sent once at series time,
/// and a later scan with the override sends nothing more for that occurrence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_override_added_between_the_reads_sends_the_occurrence_alarm_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_split_added");
	series_and_work(&root, &override_ics(""));
	let moved = root.join("dav").join("work").join("moved.ics");
	let override_text = override_ics("");
	fs::remove_file(&moved).expect("no override yet");
	let mut paused = crate::pause::hold("alarms_objects_read", "a_split_added");
	let scanning = root.clone();
	let first =
		std::thread::spawn(move || scan_count(&scanning, "a_split_added", "20300102T095000Z"));
	assert!(
		paused.reached().await,
		"the scan reached the reading of the objects"
	);
	fs::write(&moved, override_text).expect("add override");
	drop(paused);
	assert_eq!(
		first.join().expect("thread"),
		1,
		"the scan judges the objects it read"
	);
	assert_eq!(scan_count(&root, "a_split_added", "20300102T095000Z"), 0);
}

/// An override the series' own object gains between the readings is judged with
/// the series: no email at series time, one at the moved time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_override_the_series_object_gains_between_the_reads_moves_the_alarm() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_split_same");
	let series = event(
		"split",
		"20300101T100000Z",
		Some("FREQ=DAILY"),
		"TRIGGER:-PT15M",
	);
	put(&root, "series.ics", &series);
	let gained = override_ics("");
	let (_, component) = gained.split_once("BEGIN:VEVENT").expect("an event");
	let both = series.replace("END:VCALENDAR\r\n", &format!("BEGIN:VEVENT{component}"));
	let mut paused = crate::pause::hold("alarms_objects_read", "a_split_same");
	let scanning = root.clone();
	let first =
		std::thread::spawn(move || scan_count(&scanning, "a_split_same", "20300102T095000Z"));
	assert!(
		paused.reached().await,
		"the scan reached the reading of the objects"
	);
	put(&root, "series.ics", &both);
	drop(paused);
	assert_eq!(first.join().expect("thread"), 0);
	assert_eq!(scan_count(&root, "a_split_same", "20300102T125000Z"), 1);
}

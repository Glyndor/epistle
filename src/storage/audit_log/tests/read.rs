//! Reading: the order, the cursor, the filters, broken lines, the bound of
//! one page and the requests that are refused.

use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};

use super::super::{AuditLog, Request, Selection, day_number, page};
use super::noon;

fn selection(request: Request) -> Selection {
	Selection::new(&request, day_number("2026-03-20").expect("day"), |_| None).expect("a request")
}

fn put(data: &Path, day: &str, event: &str, fields: &[(&str, Value)]) {
	AuditLog::new(data)
		.append(noon(day), event, fields)
		.expect("append");
}

fn names(events: &[Value]) -> Vec<&str> {
	events
		.iter()
		.map(|event| event["event"].as_str().expect("event"))
		.collect()
}

#[test]
fn the_cursor_walks_back_over_the_days_while_events_arrive() {
	let dir = tempfile::tempdir().expect("tempdir");
	put(dir.path(), "2026-03-09", "a", &[]);
	put(dir.path(), "2026-03-09", "b", &[]);
	put(dir.path(), "2026-03-10", "c", &[]);
	put(dir.path(), "2026-03-10", "d", &[]);

	let mut request = Request {
		limit: Some(3),
		..Request::default()
	};
	let first = page(dir.path(), &selection(request.clone()), |_| true).expect("page");
	assert_eq!(names(&first.events), ["d", "c", "b"]);

	put(dir.path(), "2026-03-10", "late", &[]);
	put(dir.path(), "2026-03-11", "later", &[]);
	request.cursor = first.next;
	assert!(request.cursor.is_some());
	let second = page(dir.path(), &selection(request), |_| true).expect("page");
	assert_eq!(names(&second.events), ["a"]);
	assert_eq!(second.next, None);
}

#[test]
fn each_filter_keeps_its_events_only() {
	let dir = tempfile::tempdir().expect("tempdir");
	let alice = crate::log_id::legacy("alice");
	put(
		dir.path(),
		"2026-03-09",
		"domain.added",
		&[("domain", json!("Example.org"))],
	);
	put(
		dir.path(),
		"2026-03-10",
		"account.disabled",
		&[("account", json!(alice)), ("key", json!("ci"))],
	);
	put(
		dir.path(),
		"2026-03-11",
		"key.created",
		&[("key", json!("ci"))],
	);

	let found = |request: Request| {
		let listed = page(dir.path(), &selection(request), |_| true).expect("page");
		names(&listed.events)
			.into_iter()
			.map(str::to_string)
			.collect::<Vec<_>>()
	};
	let with = |set: fn(&mut Request)| {
		let mut request = Request::default();
		set(&mut request);
		found(request)
	};
	assert_eq!(
		with(|r| r.event = Some("domain.added".into())),
		["domain.added"]
	);
	assert_eq!(
		with(|r| r.key = Some("ci".into())),
		["key.created", "account.disabled"]
	);
	assert_eq!(
		with(|r| r.account = Some("alice".into())),
		["account.disabled"]
	);
	assert_eq!(
		with(|r| r.domain = Some("example.ORG".into())),
		["domain.added"]
	);
	assert_eq!(
		with(|r| {
			r.from = Some("2026-03-10".into());
			r.to = Some("2026-03-10".into());
		}),
		["account.disabled"]
	);
}

#[test]
fn a_broken_line_in_the_middle_is_skipped_and_counted() {
	let dir = tempfile::tempdir().expect("tempdir");
	put(dir.path(), "2026-03-10", "a", &[]);
	std::fs::OpenOptions::new()
		.append(true)
		.open(dir.path().join("audit/2026-03-10.jsonl"))
		.expect("open")
		.write_all(b"not json\n")
		.expect("write");
	put(dir.path(), "2026-03-10", "b", &[]);
	let listed = page(dir.path(), &selection(Request::default()), |_| true).expect("page");
	assert_eq!(names(&listed.events), ["b", "a"]);
	assert_eq!(listed.skipped, 1);
}

#[test]
fn one_page_reads_a_bounded_amount_and_hands_on_a_cursor() {
	let dir = tempfile::tempdir().expect("tempdir");
	put(dir.path(), "2026-03-10", "first", &[]);
	let filler = format!(
		"{{\"time\":1,\"event\":\"filler\",\"subject\":\"{}\"}}\n",
		"x".repeat(1_000)
	);
	std::fs::OpenOptions::new()
		.append(true)
		.open(dir.path().join("audit/2026-03-10.jsonl"))
		.expect("open")
		.write_all(filler.repeat(9_000).as_bytes())
		.expect("write");

	let mut request = Request {
		event: Some("first".into()),
		..Request::default()
	};
	let one = page(dir.path(), &selection(request.clone()), |_| true).expect("page");
	assert!(one.events.is_empty());
	request.cursor = one.next;
	assert!(request.cursor.is_some());
	let two = page(dir.path(), &selection(request), |_| true).expect("page");
	assert_eq!(names(&two.events), ["first"]);
	assert_eq!(two.next, None);
	assert_eq!(one.skipped + two.skipped, 0);
}

#[test]
fn a_request_that_is_not_one_is_refused() {
	let today = day_number("2026-03-20").expect("day");
	let refused = |from: &str, to: &str, cursor: &str, limit: Option<usize>| {
		let request = Request {
			from: Some(from.to_string()),
			to: Some(to.to_string()),
			cursor: Some(cursor.to_string()),
			limit,
			..Request::default()
		};
		Selection::new(&request, today, |_| None)
			.err()
			.map(|invalid| invalid.field)
	};
	assert_eq!(refused("2026-03-11", "2026-03-10", "", None), Some("from"));
	assert_eq!(refused("1970-01-01", "9999-12-31", "", None), Some("from"));
	assert_eq!(refused("2026-02-30", "", "", None), Some("from"));
	assert_eq!(refused("", "yesterday", "", None), Some("to"));
	for cursor in ["20260310-1-org", "2026-03-10", "2026-03-10.-1", "nope.4"] {
		assert_eq!(refused("", "", cursor, None), Some("cursor"), "{cursor}");
	}
	assert_eq!(refused("", "", "", Some(0)), Some("limit"));
	assert_eq!(
		selection(Request {
			limit: Some(10_000),
			..Request::default()
		})
		.limit(),
		500
	);
}

#[test]
fn an_account_whose_name_starts_like_a_pseudonym_is_found_by_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	// The second name has the very shape of a pseudonym.
	for name in ["acct-marketing", "acct-0123456789ab"] {
		let held = json!(crate::log_id::account(name));
		put(dir.path(), "2026-03-10", name, &[("account", held)]);
		let request = Request {
			account: Some(name.to_string()),
			..Request::default()
		};
		let found = page(dir.path(), &selection(request), |_| true).expect("page");
		assert_eq!(names(&found.events), [name]);
	}
}

#[test]
fn a_pseudonym_is_looked_for_as_it_is_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	for written in ["acct-0123456789ab", "acct-0123456789abcdef0123456789abcdef"] {
		put(
			dir.path(),
			"2026-03-10",
			written,
			&[("account", json!(written))],
		);
		let request = Request {
			account: Some(written.to_string()),
			..Request::default()
		};
		let found = page(dir.path(), &selection(request), |_| true).expect("page");
		assert_eq!(names(&found.events), [written]);
	}
}

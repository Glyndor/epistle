use super::*;

#[test]
fn concurrent_appends_keep_every_record_on_its_own_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let barrier = std::sync::Barrier::new(8);
	std::thread::scope(|scope| {
		for writer in 0..8 {
			let dir = dir.path();
			let barrier = &barrier;
			scope.spawn(move || {
				barrier.wait();
				for record in 0..200 {
					append(
						dir,
						Kind::Dmarc,
						"20240101",
						"org",
						&serde_json::json!({"id": writer * 200 + record}),
					)
					.expect("append");
				}
			});
		}
	});
	let bytes = std::fs::read_to_string(dir.path().join("reports/dmarc/20240101/org.jsonl"))
		.expect("read JSONL");
	let mut ids = std::collections::BTreeSet::new();
	for line in bytes.lines() {
		let value: serde_json::Value =
			serde_json::from_str(line).expect("one JSON object per line");
		assert!(
			ids.insert(value["id"].as_u64().expect("record id")),
			"duplicate record"
		);
	}
	assert!(bytes.ends_with('\n'));
	assert_eq!(ids, (0..1600).collect());
}

#[cfg(unix)]
#[test]
fn append_writes_the_jsonl_at_0600_and_directories_at_0700() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let report = serde_json::json!({ "ok": true });
	append(dir.path(), Kind::Dmarc, "20240101", "google.com", &report).expect("append");
	let day_dir = dir.path().join("reports").join("dmarc").join("20240101");
	let jsonl = day_dir.join("google.com.jsonl");
	let jsonl_mode = std::fs::metadata(&jsonl)
		.expect("stat")
		.permissions()
		.mode();
	assert_eq!(
		jsonl_mode & 0o777,
		0o600,
		"jsonl must be 0600, got {:o}",
		jsonl_mode & 0o777
	);
	for sub in [
		day_dir.as_path(),
		dir.path().join("reports").join("dmarc").as_path(),
		dir.path().join("reports").as_path(),
	] {
		let mode = std::fs::metadata(sub).expect("stat").permissions().mode();
		assert_eq!(
			mode & 0o777,
			0o700,
			"{} must be 0700, got {:o}",
			sub.display(),
			mode & 0o777
		);
	}
}

#[test]
fn day_diff_handles_year_and_month_boundaries() {
	// 2024 is a leap year.
	assert_eq!(day_diff("20240301", "20240228"), 2);
	assert_eq!(day_diff("20240101", "20231231"), 1);
	assert_eq!(day_diff("20240110", "20240105"), 5);
}

#[test]
fn prune_drops_days_older_than_window_and_keeps_recent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let today = "20240110";
	// Two old, one recent.
	for day in ["20240101", "20240105", "20240109"] {
		let path = dir.path().join("reports").join("dmarc").join(day);
		std::fs::create_dir_all(&path).expect("mkdir");
		std::fs::write(path.join("example.jsonl"), b"old line\n").expect("write");
	}
	// Also keep a file at root level for `tlsrpt`.
	let tls_root = dir.path().join("reports").join("tlsrpt");
	std::fs::create_dir_all(&tls_root).expect("mkdir");
	let path = tls_root.join("20240101");
	std::fs::create_dir_all(&path).expect("mkdir");
	std::fs::write(path.join("example.jsonl"), b"old line\n").expect("write");

	// A 4 day window from 2024-01-10 keeps 2024-01-06 onwards: the 1st and
	// the 5th go, the 9th stays.
	prune(dir.path(), today, 4);

	assert!(
		!dir.path()
			.join("reports")
			.join("dmarc")
			.join("20240101")
			.exists()
	);
	assert!(
		!dir.path()
			.join("reports")
			.join("dmarc")
			.join("20240105")
			.exists()
	);
	assert!(
		dir.path()
			.join("reports")
			.join("dmarc")
			.join("20240109")
			.exists()
	);
	assert!(
		!dir.path()
			.join("reports")
			.join("tlsrpt")
			.join("20240101")
			.exists()
	);
}

#[test]
fn prune_is_safe_when_no_reports_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	prune(dir.path(), "20240110", 90);
}

#[test]
fn append_refuses_a_day_or_org_that_leaves_its_directory() {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().join("data");
	std::fs::create_dir_all(&data).expect("data");
	for (day, org) in [
		("../x", "org"),
		("..", "org"),
		("20240101", "../x"),
		("20240101", "a/b"),
	] {
		let error =
			append(&data, Kind::Dmarc, day, org, &serde_json::json!({"id": 1})).expect_err(day);
		assert_eq!(
			error.kind(),
			std::io::ErrorKind::InvalidInput,
			"{day} {org}"
		);
	}
	assert_eq!(
		std::fs::read_dir(outer.path()).expect("read_dir").count(),
		1
	);
	assert!(!data.join("x").exists());
	assert!(!data.join("reports/x.jsonl").exists());
}

/// Past `MAX_ORG_NAMES` distinct names in one day, a report of a new name is kept
/// under `other`: the bytes stay and the files do not grow without a limit.
#[test]
fn names_past_the_cap_of_the_day_share_one_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let day = "20261108";
	for n in 0..MAX_ORG_NAMES {
		append(
			dir.path(),
			Kind::Dmarc,
			day,
			&format!("org{n}"),
			&serde_json::json!({"n": n}),
		)
		.expect("append");
	}
	let day_dir = dir
		.path()
		.join("reports")
		.join(Kind::Dmarc.dir_name())
		.join(day);
	assert_eq!(
		std::fs::read_dir(&day_dir).expect("dir").count(),
		MAX_ORG_NAMES
	);
	for n in 0..3 {
		append(
			dir.path(),
			Kind::Dmarc,
			day,
			&format!("late{n}"),
			&serde_json::json!({"late": n}),
		)
		.expect("append");
	}
	assert_eq!(
		std::fs::read_dir(&day_dir).expect("dir").count(),
		MAX_ORG_NAMES + 1,
		"one more file, the shared one"
	);
	let shared =
		std::fs::read_to_string(day_dir.join(format!("{OTHER_ORG}.jsonl"))).expect("shared");
	assert_eq!(
		shared.lines().count(),
		3,
		"all three late reports are kept: {shared}"
	);
	// A name that already has its file keeps it.
	append(
		dir.path(),
		Kind::Dmarc,
		day,
		"org0",
		&serde_json::json!({"again": 1}),
	)
	.expect("append");
	let own = std::fs::read_to_string(day_dir.join("org0.jsonl")).expect("own");
	assert_eq!(own.lines().count(), 2);
}

#[test]
fn a_line_of_exactly_the_cap_of_one_report_is_stored() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	// Two quotes and the newline make up the rest of the line.
	let report = "x".repeat(super::super::MAX_REPORT_BYTES - 3);
	append(&data_dir, Kind::Dmarc, "20240101", "org", &report).expect("append");
	let stored = std::fs::metadata(data_dir.join("reports/dmarc/20240101/org.jsonl"));
	assert_eq!(
		stored.expect("stored").len(),
		super::super::MAX_REPORT_BYTES as u64
	);
}

#[test]
fn an_outbound_tls_line_removes_nothing_from_a_full_store() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let day = data_dir.join("reports/tlsrpt-outbound/20240101");
	std::fs::create_dir_all(&day).expect("day");
	let full = std::fs::File::create(day.join("org.jsonl")).expect("create");
	let past_every_cap = super::super::budget::MAX_STORE_BYTES;
	full.set_len(past_every_cap).expect("length");

	append_to(&data_dir, OUTBOUND_TLSRPT, "20240101", "example.org", &"x").expect("append");

	let kept = std::fs::metadata(day.join("org.jsonl")).expect("kept");
	assert_eq!(kept.len(), past_every_cap);
}

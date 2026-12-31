use std::path::{Path, PathBuf};
use std::sync::{Barrier, mpsc};
use std::time::{Duration, SystemTime};

use super::{CAPS, Caps, MAX_DAY_BYTES, MAX_REPORT_BYTES, Stored, free, stored, try_room};
use crate::reports::Kind;
use crate::reports::store::{append, append_within};

fn total(data_dir: &Path, bucket: &str) -> u64 {
	stored(data_dir, bucket).iter().map(|file| file.len).sum()
}

fn world() -> (tempfile::TempDir, PathBuf) {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	(dir, data_dir)
}

/// [`super::make_room`] once the room is free.
fn make_room(data_dir: &Path, bucket: &str, day: &str, incoming: u64, caps: Caps) -> Option<()> {
	let mut room = loop {
		if let Some(room) = try_room() {
			break room;
		}
		std::thread::yield_now();
	};
	super::make_room(&mut room, data_dir, bucket, day, incoming, caps, None).then_some(())
}

/// The stored file of `org`, locked as another holder would.
fn held(data_dir: &Path, org: &str) -> std::fs::File {
	let path = put(
		data_dir,
		"dmarc",
		"20240101",
		&format!("{org}.jsonl"),
		10,
		0,
	);
	let file = std::fs::File::open(path).expect("open");
	file.lock().expect("lock");
	file
}

/// A sparse file of `len` bytes written `age` seconds ago.
fn put(data_dir: &Path, bucket: &str, day: &str, name: &str, len: u64, age: u64) -> PathBuf {
	let dir = data_dir.join("reports").join(bucket).join(day);
	std::fs::create_dir_all(&dir).expect("day");
	let path = dir.join(name);
	let file = std::fs::File::create(&path).expect("create");
	file.set_len(len).expect("length");
	file.set_modified(SystemTime::now() - Duration::from_secs(age))
		.expect("time");
	path
}

#[test]
fn many_reports_in_one_day_leave_earlier_days_whole() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 300,
		kind: 1_000,
	};
	let earlier = [
		put(&data_dir, "dmarc", "20240101", "a.jsonl", 100, 0),
		put(&data_dir, "dmarc", "20240102", "a.jsonl", 100, 0),
	];

	for number in 0..50 {
		assert!(make_room(&data_dir, "dmarc", "20240103", 100, caps).is_some());
		let name = format!("{number}.jsonl");
		put(&data_dir, "dmarc", "20240103", &name, 100, 0);
	}

	assert!(earlier.iter().all(|path| path.exists()));
	assert_eq!(total(&data_dir, "dmarc"), 500);
}

#[test]
fn many_dmarc_reports_leave_the_tls_reports_whole() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 200,
		kind: 300,
	};
	let tls = put(&data_dir, "tlsrpt", "20240101", "a.jsonl", 300, 0);

	for day in 20240101..20240121 {
		let day = day.to_string();
		assert!(make_room(&data_dir, "dmarc", &day, 100, caps).is_some());
		put(&data_dir, "dmarc", &day, "a.jsonl", 100, 0);
	}

	assert!(tls.exists());
	assert_eq!(total(&data_dir, "dmarc"), 300);
}

#[test]
fn the_largest_file_of_the_largest_day_goes_first() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 1_000,
		kind: 450,
	};
	let large = put(&data_dir, "dmarc", "20240101", "large.jsonl", 150, 3_600);
	let small = put(&data_dir, "dmarc", "20240101", "small.jsonl", 100, 0);
	let alone = put(&data_dir, "dmarc", "20240102", "alone.jsonl", 200, 0);

	assert!(make_room(&data_dir, "dmarc", "20240103", 100, caps).is_some());

	assert!(!large.exists());
	assert!(small.exists() && alone.exists());
}

#[test]
fn between_equals_the_newest_goes() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 1_000,
		kind: 400,
	};
	let earlier = put(&data_dir, "dmarc", "20240101", "a.jsonl", 200, 0);
	let older = put(&data_dir, "dmarc", "20240102", "old.jsonl", 100, 3_600);
	let newer = put(&data_dir, "dmarc", "20240102", "new.jsonl", 100, 60);

	assert!(make_room(&data_dir, "dmarc", "20240103", 100, caps).is_some());

	assert!(!newer.exists());
	assert!(earlier.exists() && older.exists());
}

#[test]
fn a_report_larger_than_what_would_go_is_not_stored() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 1_000,
		kind: 300,
	};
	let files = ["a.jsonl", "b.jsonl", "c.jsonl"]
		.map(|name| put(&data_dir, "dmarc", "20240101", name, 100, 0));

	assert!(make_room(&data_dir, "dmarc", "20240102", 101, caps).is_none());

	assert!(files.iter().all(|path| path.exists()));
}

#[test]
fn a_full_day_makes_room_within_itself() {
	let (_dir, data_dir) = world();
	let other = put(&data_dir, "dmarc", "20240101", "a.jsonl", MAX_DAY_BYTES, 0);
	let full = put(&data_dir, "dmarc", "20240102", "a.jsonl", MAX_DAY_BYTES, 0);

	append(&data_dir, Kind::Dmarc, "20240102", "org", &"x").expect("append");

	assert!(other.exists());
	assert!(!full.exists());
}

#[test]
fn each_kind_holds_at_most_its_half_of_the_total() {
	let (_dir, data_dir) = world();
	assert_eq!(CAPS.day, 64 * 1024 * 1024);
	assert_eq!(CAPS.kind, 256 * 1024 * 1024);
	for day in 20240101..20240105 {
		let day = day.to_string();
		put(&data_dir, "tlsrpt", &day, "a.jsonl", MAX_DAY_BYTES, 0);
	}

	append(&data_dir, Kind::TlsRpt, "20240105", "org", &"x").expect("append");

	assert_eq!(total(&data_dir, "tlsrpt"), 3 * MAX_DAY_BYTES + 4);
}

#[test]
fn a_report_past_the_cap_of_one_is_not_stored() {
	let (_dir, data_dir) = world();
	let large = "x".repeat(MAX_REPORT_BYTES);
	assert!(append(&data_dir, Kind::Dmarc, "20240101", "org", &large).is_err());
	assert_eq!(total(&data_dir, "dmarc"), 0);

	let real = "x".repeat(MAX_REPORT_BYTES / 2);
	append(&data_dir, Kind::Dmarc, "20240101", "org", &real).expect("append");
	assert_eq!(total(&data_dir, "dmarc"), real.len() as u64 + 3);
}

#[cfg(unix)]
#[test]
fn a_link_in_a_day_folder_is_neither_counted_nor_followed() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 100,
		kind: 100,
	};
	let real = put(&data_dir, "dmarc", "20240101", "real.jsonl", 100, 0);
	let target = data_dir.join("target");
	std::fs::write(&target, "x".repeat(500)).expect("target");
	let link = real.with_file_name("link.jsonl");
	std::os::unix::fs::symlink(&target, &link).expect("link");
	assert_eq!(total(&data_dir, "dmarc"), 100);

	assert!(make_room(&data_dir, "dmarc", "20240101", 100, caps).is_some());

	assert!(!real.exists());
	assert!(link.symlink_metadata().is_ok());
	assert_eq!(std::fs::read(&target).expect("target").len(), 500);
}

#[test]
fn a_refusal_removes_nothing() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 100,
		kind: 100,
	};
	let kept = put(&data_dir, "dmarc", "20240101", "kept.jsonl", 50, 0);

	assert!(make_room(&data_dir, "dmarc", "20240101", 80, caps).is_none());

	assert!(kept.exists());
	assert_eq!(total(&data_dir, "dmarc"), 50);
}

#[cfg(unix)]
#[test]
fn a_day_folder_linked_outside_the_data_folder_is_neither_counted_nor_removed() {
	let (_dir, data_dir) = world();
	let (_other, elsewhere) = world();
	let caps = Caps {
		day: 100,
		kind: 100,
	};
	let outside = put(&elsewhere, "dmarc", "20240101", "outside.jsonl", 500, 60);
	let real = put(&data_dir, "dmarc", "20240102", "real.jsonl", 100, 0);
	let link = real.parent().expect("day").with_file_name("20240101");
	std::os::unix::fs::symlink(outside.parent().expect("day"), &link).expect("link");
	assert_eq!(total(&data_dir, "dmarc"), 100);

	assert!(make_room(&data_dir, "dmarc", "20240102", 100, caps).is_some());

	assert!(!real.exists());
	assert!(link.symlink_metadata().is_ok());
	assert_eq!(outside.metadata().expect("outside").len(), 500);
}

#[test]
fn two_writers_of_one_organisation_lose_no_line_and_keep_the_day_cap() {
	let line = "x".repeat(100);
	let len = line.len() as u64 + 3;
	// Room for one line beside the other file, which goes for the second.
	let caps = Caps {
		day: 1000 + len,
		kind: 1000 + len,
	};
	for _ in 0..200 {
		let (_dir, data_dir) = world();
		put(&data_dir, "dmarc", "20240101", "other.jsonl", 1000, 0);
		let start = Barrier::new(2);

		std::thread::scope(|scope| {
			for _ in 0..2 {
				scope.spawn(|| {
					start.wait();
					append_within(&data_dir, "dmarc", "20240101", "org", &line, caps)
						.expect("append");
				});
			}
		});

		let file = data_dir.join("reports/dmarc/20240101/org.jsonl");
		let stored = std::fs::read_to_string(file).expect("read");
		assert_eq!(stored.lines().count(), 2);
		assert!(total(&data_dir, "dmarc") <= caps.day);
	}
}

#[test]
fn two_that_make_room_at_once_remove_no_more_than_needed() {
	let caps = Caps {
		day: 130,
		kind: 130,
	};
	for _ in 0..50 {
		let (_dir, data_dir) = world();
		for (age, name) in ["a.jsonl", "b.jsonl", "c.jsonl"].into_iter().enumerate() {
			put(&data_dir, "dmarc", "20240101", name, 40, age as u64);
		}
		let start = Barrier::new(2);

		std::thread::scope(|scope| {
			for _ in 0..2 {
				scope.spawn(|| {
					start.wait();
					assert!(make_room(&data_dir, "dmarc", "20240101", 20, caps).is_some());
				});
			}
		});

		assert_eq!(total(&data_dir, "dmarc"), 80);
	}
}

#[test]
fn a_report_that_no_removal_fits_leaves_everything() {
	for (day, kind) in [(10, 1000), (1000, 10)] {
		let (_dir, data_dir) = world();
		put(&data_dir, "dmarc", "20240101", "a.jsonl", 80, 0);
		put(&data_dir, "dmarc", "20240101", "b.jsonl", 50, 0);

		let caps = Caps { day, kind };
		assert!(make_room(&data_dir, "dmarc", "20240101", 40, caps).is_none());

		assert_eq!(total(&data_dir, "dmarc"), 130);
	}
}

#[test]
fn a_report_whose_file_is_taken_does_not_stop_another_organisation() {
	let (_dir, data_dir) = world();
	let holder = held(&data_dir, "taken");
	let limit = Duration::from_secs(10);
	let append_of = |org: &'static str| {
		let (done, result) = mpsc::channel();
		let data_dir = data_dir.clone();
		std::thread::spawn(move || {
			let stored = append_within(&data_dir, "dmarc", "20240101", org, &"line", CAPS);
			done.send(stored.map_err(|error| error.kind())).ok();
		});
		result
	};

	let taken = append_of("taken");
	// Long enough for the first append to be waiting for its file.
	std::thread::sleep(Duration::from_millis(100));
	let other = append_of("other");

	assert_eq!(other.recv_timeout(limit).expect("other ends"), Ok(()));
	assert_eq!(
		taken.recv_timeout(limit).expect("taken ends"),
		Err(std::io::ErrorKind::WouldBlock)
	);
	drop(holder);
	assert_eq!(total(&data_dir, "dmarc"), 10 + 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_timer_goes_on_while_an_append_waits() {
	let (_dir, data_dir) = world();
	let holder = held(&data_dir, "taken");
	let limit = Duration::from_secs(10);
	let (started, starts) = tokio::sync::oneshot::channel();
	let appender = tokio::spawn(async move {
		started.send(()).ok();
		append_within(&data_dir, "dmarc", "20240101", "taken", &"line", CAPS)
	});
	tokio::time::timeout(limit, starts)
		.await
		.expect("in time")
		.expect("started");

	let timer = tokio::spawn(tokio::time::sleep(Duration::from_millis(20)));
	tokio::time::timeout(limit, timer)
		.await
		.expect("in time")
		.expect("timer");

	assert!(!appender.is_finished());
	let stored = tokio::time::timeout(limit, appender)
		.await
		.expect("in time")
		.expect("appender");
	assert!(stored.is_err());
	drop(holder);
}

#[test]
fn a_refused_append_writes_nothing() {
	let (_dir, data_dir) = world();
	let kept = put(&data_dir, "dmarc", "20240101", "org.jsonl", 80, 0);
	let caps = Caps { day: 85, kind: 85 };

	for org in ["org", "new"] {
		let line = "x".repeat(100);
		assert!(append_within(&data_dir, "dmarc", "20240101", org, &line, caps).is_err());
	}

	assert_eq!(total(&data_dir, "dmarc"), 80);
	assert!(!kept.with_file_name("new.jsonl").exists());
}

#[test]
fn a_line_whose_file_makes_the_room_goes_to_a_new_file() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 250,
		kind: 1_000,
	};
	let file = put(&data_dir, "dmarc", "20240101", "org.jsonl", 200, 0);
	let other = put(&data_dir, "dmarc", "20240101", "other.jsonl", 40, 0);
	let line = "x".repeat(100);

	append_within(&data_dir, "dmarc", "20240101", "org", &line, caps).expect("append");

	let stored = std::fs::read_to_string(file).expect("read");
	assert_eq!(stored, format!("\"{line}\"\n"));
	assert_eq!(other.metadata().expect("other").len(), 40);
}

#[test]
fn a_report_that_fits_exactly_removes_nothing() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 100,
		kind: 100,
	};
	let kept = put(&data_dir, "dmarc", "20240101", "kept.jsonl", 50, 0);

	assert!(make_room(&data_dir, "dmarc", "20240101", 50, caps).is_some());

	assert!(kept.exists());
}

#[test]
fn a_report_larger_than_a_day_leaves_earlier_days() {
	let (_dir, data_dir) = world();
	let caps = Caps {
		day: 100,
		kind: 200,
	};
	let earlier = put(&data_dir, "dmarc", "20240101", "a.jsonl", 200, 0);

	assert!(make_room(&data_dir, "dmarc", "20240102", 150, caps).is_none());

	assert!(earlier.exists());
}

#[test]
fn an_append_that_finds_the_room_taken_writes_nothing() {
	// The room belongs to the whole process, so this test holds it in one of
	// its own, where no other test appends.
	const ALONE: &str = "EPISTLE_TEST_ROOM_TAKEN";
	if std::env::var_os(ALONE).is_none() {
		let module = module_path!().split_once("::").expect("crate").1;
		let name = format!("{module}::an_append_that_finds_the_room_taken_writes_nothing");
		let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
			.args([name.as_str(), "--exact"])
			.env(ALONE, "1")
			.output()
			.expect("run");
		let said = String::from_utf8_lossy(&output.stdout);
		assert!(
			output.status.success() && said.contains("1 passed"),
			"{said}"
		);
		return;
	}
	let (_dir, data_dir) = world();
	let _room = try_room().expect("room");
	let (done, result) = mpsc::channel();
	let appender = data_dir.clone();
	std::thread::spawn(move || {
		let stored = append_within(&appender, "dmarc", "20240101", "org", &"line", CAPS);
		done.send(stored.map_err(|error| error.kind())).ok();
	});

	assert_eq!(
		result.recv_timeout(Duration::from_secs(10)).expect("ends"),
		Err(std::io::ErrorKind::WouldBlock)
	);
	assert!(stored(&data_dir, "dmarc").is_empty());
}

#[test]
fn appends_of_many_organisations_at_once_are_all_stored() {
	let (_dir, data_dir) = world();
	for day in 20240101..20240111 {
		let day = day.to_string();
		for number in 0..300 {
			let name = format!("{number}.jsonl");
			put(&data_dir, "dmarc", &day, &name, 10, 0);
		}
	}
	let start = Barrier::new(30);

	std::thread::scope(|scope| {
		for number in 0..30 {
			let (data_dir, start) = (&data_dir, &start);
			scope.spawn(move || {
				start.wait();
				let org = format!("org{number}");
				append(data_dir, Kind::Dmarc, "20240201", &org, &"line").expect("append");
			});
		}
	});

	assert_eq!(total(&data_dir, "dmarc"), 3_000 * 10 + 30 * 7);
}

#[test]
fn a_file_that_cannot_be_removed_is_passed_over() {
	let (_dir, data_dir) = world();
	let day = std::ffi::OsString::from("20240101");
	// A folder that is not empty stands for the file that cannot be removed.
	let stuck = data_dir.join("reports/dmarc/20240101/a.jsonl");
	std::fs::create_dir_all(&stuck).expect("folder");
	let kept = stuck.join("inside");
	std::fs::write(&kept, "x").expect("inside");
	let other = put(&data_dir, "dmarc", "20240101", "b.jsonl", 100, 0);
	let listed = || {
		[(&stuck, 200), (&other, 100)]
			.map(|(path, len)| Stored {
				day: day.clone(),
				written: SystemTime::now(),
				path: path.clone(),
				len,
				stuck: false,
			})
			.into_iter()
			.collect::<Vec<_>>()
	};
	let caps = |kind| Caps { day: 1_000, kind };

	assert!(!free(&mut listed(), "dmarc", &day, 100, caps(250), None));
	assert!(other.exists());
	assert!(free(&mut listed(), "dmarc", &day, 100, caps(350), None));

	assert!(!other.exists());
	assert!(kept.exists());
}

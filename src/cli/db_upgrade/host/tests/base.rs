//! The bounded query: it answers, fails with the reason, or is stopped.

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use super::query_within_program;
use super::{Podup, Stack};

fn program(dir: &std::path::Path, body: &str) -> String {
	let path = dir.join("podup");
	std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	path.to_string_lossy().into_owned()
}

fn ask(program: &str, limit: Duration) -> Result<String, String> {
	// A script written a moment ago can still be open for writing in a
	// sibling test's fork: wait that out.
	for _ in 0..50 {
		let answer = ask_once(program, limit);
		if answer
			.as_ref()
			.err()
			.is_none_or(|e| !e.contains("Text file busy"))
		{
			return answer;
		}
		std::thread::sleep(Duration::from_millis(40));
	}
	ask_once(program, limit)
}

fn ask_once(program: &str, limit: Duration) -> Result<String, String> {
	query_within_program(
		program,
		std::path::Path::new("/nonexistent/compose.yaml"),
		"SELECT 1",
		limit,
	)
}

#[test]
fn an_answer_in_time_is_returned_trimmed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let podup = program(dir.path(), "echo '  16.4|1  '");
	assert_eq!(ask(&podup, Duration::from_secs(10)).unwrap(), "16.4|1");
}

#[test]
fn a_failure_carries_the_status_and_what_psql_said() {
	let dir = tempfile::tempdir().expect("tempdir");
	let podup = program(dir.path(), "echo 'psql: FATAL: no' >&2; exit 2");
	let error = ask(&podup, Duration::from_secs(10)).unwrap_err();
	assert!(error.starts_with("the query in db failed ("), "{error}");
	assert!(error.ends_with("psql: FATAL: no"), "{error}");
}

#[test]
fn a_query_that_never_answers_is_stopped_at_the_limit() {
	let dir = tempfile::tempdir().expect("tempdir");
	let podup = program(dir.path(), "exec sleep 30");
	let began = Instant::now();
	let error = ask(&podup, Duration::from_millis(300)).unwrap_err();
	assert!(error.contains("did not answer within"), "{error}");
	assert!(
		began.elapsed() < Duration::from_secs(10),
		"the query was not stopped: {:?}",
		began.elapsed()
	);
}

#[test]
fn a_program_that_is_not_there_is_reported() {
	let error = ask("/nonexistent/podup", Duration::from_secs(1)).unwrap_err();
	assert!(error.starts_with("cannot run podup exec"), "{error}");
}

#[test]
fn sql_with_a_single_quote_is_refused_before_anything_runs() {
	let error = query_within_program(
		"/nonexistent/podup",
		std::path::Path::new("/c.yaml"),
		"SELECT 'x'",
		Duration::from_secs(1),
	)
	.unwrap_err();
	assert_eq!(error, "the query contains a single quote");
}

#[test]
fn an_answer_after_a_lot_of_noise_is_not_taken_for_a_timeout() {
	let dir = tempfile::tempdir().expect("tempdir");
	// Three megabytes on stderr before the answer: a reader that waits for
	// the child to exit first would block it on a full pipe and time out.
	let podup = program(
		dir.path(),
		"head -c 3000000 /dev/zero | tr '\\0' x >&2; echo '16.4|1'",
	);
	assert_eq!(ask(&podup, Duration::from_secs(20)).unwrap(), "16.4|1");
}

#[test]
fn an_answer_that_is_too_large_is_refused_not_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let podup = program(dir.path(), "head -c 3000000 /dev/zero | tr '\\0' y");
	let error = ask(&podup, Duration::from_secs(20)).unwrap_err();
	assert_eq!(error, "the answer of the query is larger than 1 MiB");
}

#[test]
fn what_the_stopped_query_started_is_stopped_with_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let pidfile = dir.path().join("grandchild.pid");
	let podup = program(
		dir.path(),
		&format!("sleep 60 &\necho $! > {}\nwait", pidfile.display()),
	);
	let error = ask(&podup, Duration::from_millis(500)).unwrap_err();
	assert!(error.contains("did not answer within"), "{error}");
	let pid = std::fs::read_to_string(&pidfile)
		.expect("pid")
		.trim()
		.to_string();
	let mut gone = false;
	for _ in 0..100 {
		// A killed child may linger as a zombie until its parent reaps it.
		let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
		if stat.is_empty() || stat.contains(") Z ") {
			gone = true;
			break;
		}
		std::thread::sleep(Duration::from_millis(50));
	}
	assert!(gone, "process {pid} outlived the query");
}

/// The upgrade holds the common lock from its first read to its last write,
/// minutes apart, so a read that waits on a fifo holds the lock with it. The
/// generated file has to be named instead, inside a few seconds.
#[test]
fn a_fifo_at_the_generated_compose_path_is_refused_instead_of_waited_on() {
	use crate::cli::init::compose_read::fifo_at;
	use std::sync::mpsc;
	for linked in [false, true] {
		let dir = tempfile::tempdir().expect("tempdir");
		let fifo = dir.path().join("compose.fifo");
		fifo_at(&fifo);
		let compose = dir.path().join("compose.yaml");
		if linked {
			std::os::unix::fs::symlink(&fifo, &compose).expect("link");
		} else {
			std::fs::rename(&fifo, &compose).expect("move");
		}
		let label = format!("a {} fifo", if linked { "linked" } else { "direct" });
		let (sender, receiver) = mpsc::channel();
		let mut stack = Podup {
			compose: compose.clone(),
			data_dir: dir.path().to_path_buf(),
			database: toml::from_str(r#"url = "postgres://epistle@localhost/epistle""#)
				.expect("database"),
			config_path: dir.path().join("mail.toml"),
			held: None,
		};
		let reading = std::thread::spawn(move || sender.send(stack.compose()).ok());
		let value = receiver.recv_timeout(Duration::from_secs(5));
		if value.is_err() {
			drop(std::fs::OpenOptions::new().write(true).open(&fifo));
		}
		let error = value
			.unwrap_or_else(|_| panic!("{label}: the upgrade waited for a fifo writer"))
			.expect_err(&label);
		reading.join().expect("the reading thread panicked");
		assert!(error.contains("must be a regular file"), "{label}: {error}");
		assert!(
			error.contains(&compose.display().to_string()),
			"{label}: {error}"
		);
	}
}

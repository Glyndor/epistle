//! Restores into one data directory: two at once, and a restore killed with
//! SIGKILL at each storage call it makes.
//!
//! Invariants:
//! - Two restores into one empty data directory at once: exactly one ends with
//!   success and the other refuses, and what is there is the archive's files,
//!   each whole.
//! - A restore killed with SIGKILL at any storage call: the next plain restore
//!   either leaves the data directory equal to an uninterrupted restore, or
//!   refuses by name; a restore with `--force` then leaves it equal to an
//!   uninterrupted restore of the same archive.
//!
//! The hook for the first invariant: the first restore checks its target and
//! then copies the archive it reads from a standard input that stays open. Its
//! copy file is the proof that the check has passed, so the second restore
//! starts after the first one has been admitted and before it writes anything.
//! The kill invariant uses the crash tracer of `crash_trace`, which stops the
//! restore at each write, sync and rename under its directory. The archive is
//! written to standard input only once the tracer is armed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{collections::BTreeMap, sync::mpsc};

use super::cli;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use super::crash_trace;
use super::support::*;

/// The most storage calls a single restore is allowed to make in the sweep.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_CUTS: usize = 200;

/// What a restore reads of its archive before it makes the copy: the head of an
/// encrypted one, at most 1,184 bytes.
const SEALED_HEAD: usize = 1_184;

/// The archive of a small store: two messages, the first one Seen.
fn archive(root: &Path) -> Vec<u8> {
	archive_of(root, &[0, 1])
}

/// The archive of a store that holds the messages `ids`, number 0 Seen.
fn archive_of(root: &Path, ids: &[usize]) -> Vec<u8> {
	let source = root.join("source");
	let data = source.join("data");
	std::fs::create_dir_all(&data).expect("source data directory");
	let config = cli::config(&source, "mail.toml", &data);
	let config = config.to_str().expect("UTF-8 path");
	let maildir = cli::maildir(&source, ids, &[0]);
	let maildir = maildir.to_str().expect("UTF-8 path");
	let imported = cli::run(&[
		"import",
		"--config",
		config,
		"--account",
		"tester",
		"--maildir",
		maildir,
	]);
	assert!(
		imported.status.success(),
		"seed={SEED:#x} setup import failed: {}",
		String::from_utf8_lossy(&imported.stderr)
	);
	let backup = cli::run(&["backup", "--config", config]);
	assert!(
		backup.status.success(),
		"seed={SEED:#x} setup backup failed: {}",
		String::from_utf8_lossy(&backup.stderr)
	);
	backup.stdout
}

/// An empty data directory `root/<name>/data` and the configuration naming it.
fn target(root: &Path, name: &str) -> (PathBuf, PathBuf) {
	let base = root.join(name);
	let data = base.join("data");
	std::fs::create_dir_all(&data).expect("target data directory");
	let config = cli::config(&base, "mail.toml", &data);
	(data, config)
}

/// A restore of `archive` through `config`, with `--force` when asked for.
fn restore(config: &Path, archive: &[u8], force: bool) -> std::process::Output {
	let config = config.to_str().expect("UTF-8 path");
	let mut args = vec!["restore", "--config", config, "--yes"];
	if force {
		args.push("--force");
	}
	cli::run_with_input(&args, archive)
}

/// The restore copies its archive to a file beside the data directory once it
/// has read the head and its check has passed; this waits until that file exists.
fn wait_for_copy(base: &Path) {
	let deadline = Instant::now() + CASE_BUDGET;
	while !copy_exists(base) {
		assert!(
			Instant::now() < deadline,
			"the first restore never copied its archive"
		);
		std::thread::sleep(Duration::from_millis(2));
	}
}

fn copy_exists(base: &Path) -> bool {
	std::fs::read_dir(base).is_ok_and(|entries| {
		entries.flatten().any(|entry| {
			entry
				.file_name()
				.to_string_lossy()
				.starts_with(".epistle-restore-")
		})
	})
}

#[test]
fn two_restores_into_one_directory_admit_only_one() {
	seed("two restores");
	let root = tempfile::tempdir().expect("root");
	let ids: Vec<usize> = (0..60).collect();
	let archive = archive_of(root.path(), &ids);
	assert!(
		archive.len() > 2 * SEALED_HEAD,
		"seed={SEED:#x} an archive of {} bytes is all head",
		archive.len()
	);
	let (baseline_data, baseline_config) = target(root.path(), "baseline");
	let done = restore(&baseline_config, &archive, false);
	assert!(
		done.status.success(),
		"seed={SEED:#x} baseline restore failed: {}",
		String::from_utf8_lossy(&done.stderr)
	);
	let baseline = cli::tree(&baseline_data);

	let (data, config) = target(root.path(), "shared");
	let base = config.parent().expect("target directory").to_path_buf();
	let config = config.to_str().expect("UTF-8 path");
	let args = ["restore", "--config", config, "--yes"];
	let mut first = cli::spawn(&args);
	let mut first_stdin = first.stdin.take().expect("piped standard input");
	// A restore reads the head of its archive before it makes the copy, and
	// reads on until the end: all but one byte holds it between the two.
	let (most, last) = archive.split_at(archive.len() - 1);
	first_stdin.write_all(most).expect("feed the first restore");
	wait_for_copy(&base);
	let second = cli::run_with_input(&args, &archive);
	first_stdin
		.write_all(last)
		.expect("end the archive of the first restore");
	drop(first_stdin);
	let first = first
		.wait_with_output()
		.expect("wait for the first restore");

	let first_admitted = first.status.success();
	let second_admitted = second.status.success();
	assert!(
		first_admitted != second_admitted,
		"seed={SEED:#x} exactly one restore into one directory must be admitted; first: {} second: {}",
		String::from_utf8_lossy(&first.stderr),
		String::from_utf8_lossy(&second.stderr)
	);
	let refused = if first_admitted { &second } else { &first };
	let text = format!(
		"{}{}",
		String::from_utf8_lossy(&refused.stdout),
		String::from_utf8_lossy(&refused.stderr)
	);
	// The first restore holds the store from before it reads its archive, so
	// the other one is refused there.
	assert!(
		text.contains("restore needs the server stopped and no other offline write running"),
		"seed={SEED:#x} the refused restore did not name its refusal: {text}"
	);
	assert_eq!(
		cli::tree(&data),
		baseline,
		"seed={SEED:#x} the shared data directory is not the archive, whole"
	);
}

/// The files of a data directory after a kill. A write cut short by SIGKILL
/// leaves its temporary file beside the destination, and no later run removes
/// it, so those files are not part of the restored state and are left out.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn restored(data: &Path) -> BTreeMap<String, Vec<u8>> {
	let mut files = cli::tree(data);
	files.retain(|name, _| !name.contains(".epistle-restore-"));
	files
}

/// After a kill at `cut`, a plain run either completes the data directory or is
/// refused by name, and a run with `--force` then leaves it equal to `baseline`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn next_run_completes(
	config: &Path,
	archive: &[u8],
	baseline: &BTreeMap<String, Vec<u8>>,
	data: &Path,
	cut: usize,
) {
	let plain = restore(config, archive, false);
	if plain.status.success() {
		assert_eq!(
			restored(data),
			*baseline,
			"seed={SEED:#x} cut={cut}: a plain run finished on another state"
		);
	} else {
		let text = format!(
			"{}{}",
			String::from_utf8_lossy(&plain.stdout),
			String::from_utf8_lossy(&plain.stderr)
		);
		assert!(
			text.contains("refusing to restore"),
			"seed={SEED:#x} cut={cut}: a plain run failed without naming the refusal: {text}"
		);
	}
	let forced = restore(config, archive, true);
	assert!(
		forced.status.success(),
		"seed={SEED:#x} cut={cut}: the forced run failed: {}",
		String::from_utf8_lossy(&forced.stderr)
	);
	assert_eq!(
		restored(data),
		*baseline,
		"seed={SEED:#x} cut={cut}: the forced run did not restore the archive whole"
	);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn sigkill_at_each_storage_call_of_a_restore_leaves_a_state_the_next_run_completes() {
	seed("sigkill restore");
	let root = tempfile::tempdir().expect("root");
	let archive = archive(root.path());
	let (baseline_data, baseline_config) = target(root.path(), "baseline");
	let done = restore(&baseline_config, &archive, false);
	assert!(
		done.status.success(),
		"seed={SEED:#x} baseline restore failed: {}",
		String::from_utf8_lossy(&done.stderr)
	);
	let baseline = cli::tree(&baseline_data);

	let mut cut = 0;
	loop {
		assert!(
			cut < MAX_CUTS,
			"seed={SEED:#x} a restore makes more storage calls than the bound"
		);
		let attempt = tempfile::tempdir().expect("attempt root");
		let (data, config) = target(attempt.path(), "restore");
		let base = config.parent().expect("target directory").to_path_buf();
		let config_text = config.to_str().expect("UTF-8 path");
		let mut child = cli::spawn(&["restore", "--config", config_text, "--yes"]);
		let pid = child.id() as i32;
		let mut input = child.stdin.take().expect("piped standard input");
		let (ready_tx, ready_rx) = mpsc::sync_channel(1);
		let tracer =
			std::thread::spawn(move || crash_trace::kill_at(pid, pid, base, cut, ready_tx));
		ready_rx
			.recv_timeout(DEADLINE)
			.expect("ptrace readiness; Linux ptrace permission required");
		// A child killed mid-copy closes its end of the pipe; the write then
		// fails, and that is the outcome this sweep is about.
		let _ = input.write_all(&archive);
		drop(input);
		let outcome = tracer.join().expect("tracer thread");
		// The tracer has collected the child; this releases the handle.
		let _ = child.wait();
		match outcome {
			Ok(point) => {
				eprintln!("seed={SEED:#x} cut={cut} reached {point}");
				next_run_completes(&config, &archive, &baseline, &data, cut);
			}
			Err(error) => {
				let text = error.to_string();
				assert!(
					text.starts_with("child exited before cut"),
					"seed={SEED:#x} cut={cut}: unexpected tracer failure: {text}"
				);
				assert!(
					text.ends_with("status=0"),
					"seed={SEED:#x} cut={cut}: the restore did not finish cleanly: {text}"
				);
				assert_eq!(
					restored(&data),
					baseline,
					"seed={SEED:#x} cut={cut}: the restore that finished is not the archive, whole"
				);
				break;
			}
		}
		cut += 1;
	}
	assert!(
		cut > 0,
		"seed={SEED:#x} no storage call of a restore was reached"
	);
}

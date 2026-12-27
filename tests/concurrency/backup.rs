//! A backup taken while mail is still being delivered, restored into another
//! data directory.
//!
//! Invariant: every message stored before the backup started is in the
//! restored store exactly once, whole, with its flags. A message delivered
//! while the backup runs may or may not be in the archive, but when it is, it
//! is there once and whole. No stored message is cut.
//!
//! The hook: the delivery is an import whose standard input stays open after
//! its first entry is stored. The backup starts at that point, so the first
//! entry is acknowledged before the backup begins. The rest of the stream is
//! released right after the backup process is spawned. The spawn does not wait
//! for the backup to read or create anything, so the deliveries and the backup
//! may overlap, and which of the two reaches a given file first is not fixed.

use std::io::Write;

use super::cli::{self, LINES};
use super::support::*;

#[test]
fn backup_during_delivery_holds_every_message_stored_before_it() {
	seed("backup during delivery");
	let root = tempfile::tempdir().expect("root");
	let source = root.path().join("source");
	let source_data = source.join("data");
	std::fs::create_dir_all(&source_data).expect("source data directory");
	let source_config = cli::config(&source, "mail.toml", &source_data);
	let source_config = source_config.to_str().expect("UTF-8 path");

	// Stored with the Seen flag, before the backup starts.
	let seen_ids: [usize; 3] = [0, 1, 2];
	let maildir = cli::maildir(root.path(), &seen_ids, &[0, 1]);
	let maildir = maildir.to_str().expect("UTF-8 path");
	let imported = cli::run(&[
		"import",
		"--config",
		source_config,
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

	let streamed_ids: Vec<usize> = (100..106).collect();
	let (head, rest) = cli::mbox_held(&streamed_ids);
	let mut delivery = cli::spawn(&["import", "--config", source_config, "--account", "tester"]);
	let mut delivery_stdin = delivery.stdin.take().expect("piped standard input");
	delivery_stdin
		.write_all(&head)
		.expect("feed the first entry");
	cli::wait_for_stored(&source_data, seen_ids.len() + 1);

	let mut backup = cli::spawn(&["backup", "--config", source_config]);
	drop(backup.stdin.take());
	delivery_stdin.write_all(&rest).expect("feed the rest");
	drop(delivery_stdin);
	let archive = backup.wait_with_output().expect("wait for the backup");
	assert!(
		archive.status.success(),
		"seed={SEED:#x} backup failed: {}",
		String::from_utf8_lossy(&archive.stderr)
	);
	let delivery = delivery.wait_with_output().expect("wait for the delivery");
	assert!(
		delivery.status.success(),
		"seed={SEED:#x} delivery failed: {}",
		String::from_utf8_lossy(&delivery.stderr)
	);

	let target_root = root.path().join("target");
	let target = target_root.join("data");
	std::fs::create_dir_all(&target).expect("target data directory");
	let target_config = cli::config(&target_root, "mail.toml", &target);
	let target_config = target_config.to_str().expect("UTF-8 path");
	let restored = cli::run_with_input(
		&["restore", "--config", target_config, "--yes"],
		&archive.stdout,
	);
	assert!(
		restored.status.success(),
		"seed={SEED:#x} restore failed: {}",
		String::from_utf8_lossy(&restored.stderr)
	);

	let stored = inventory(mailbox(&target), LINES, false);
	for id in seen_ids.iter().chain(&streamed_ids[..1]) {
		assert_eq!(
			stored.get(id),
			Some(&1),
			"seed={SEED:#x} message {id}, stored before the backup started, is not restored exactly once"
		);
	}
	for (id, count) in &stored {
		let known = seen_ids.contains(id) || streamed_ids.contains(id);
		assert!(
			known && *count == 1,
			"seed={SEED:#x} unexpected or duplicated message {id} in the restored store"
		);
	}
	let seen = cli::inbox(&target)
		.into_iter()
		.filter(|(_, seen)| *seen)
		.count();
	assert_eq!(
		seen, 2,
		"seed={SEED:#x} the restored store lost the Seen flags of the messages stored before the backup"
	);
}

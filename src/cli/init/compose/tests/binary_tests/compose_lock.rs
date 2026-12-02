//! The apply phase writes the compose file, and the configuration of `certs`
//! beside it, under the lock every other writer of the compose file takes.

use std::path::Path;

use super::apply_host_binary::answers_with_image;
use super::*;

/// While another command holds the lock beside the compose file, the apply
/// phase writes nothing; once it is released the file is written.
#[test]
fn the_apply_phase_waits_for_the_compose_lock_before_it_writes() {
	let root = tempfile::tempdir().expect("tempdir");
	let mut answers = answers_with_image(Some("ghcr.io/glyndor/epistle:test"));
	answers.data_dir = root.path().join("data");
	let compose = compose_file_path(&answers.data_dir);
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose dir");
	let held = crate::cli::compose::lock::acquire(&crate::storage::locked::lock_path(&compose))
		.expect("the lock is free");

	let worker = answers.clone();
	let handle = std::thread::spawn(move || {
		let mut report = Report::default();
		write_compose_step_with_host_binary(&worker, &mut report, Path::new("/nonexistent")).is_ok()
	});
	std::thread::sleep(std::time::Duration::from_millis(500));
	assert!(
		!compose.exists(),
		"nothing is written while the lock is held"
	);
	assert!(!handle.is_finished(), "the apply phase waits for the lock");

	drop(held);
	assert!(
		handle.join().expect("worker"),
		"the write succeeds once the lock is free"
	);
	assert!(compose.is_file());
}

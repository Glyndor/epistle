use std::time::{Duration, SystemTime};

use super::*;

/// A file as a dead run leaves it, written `age` ago.
fn left(path: &Path, age: Duration) {
	private(path, "left");
	std::fs::File::options()
		.write(true)
		.open(path)
		.expect("open")
		.set_modified(SystemTime::now() - age)
		.expect("time");
}

fn staged() -> String {
	format!(".service.{}.tmp", uuid::Uuid::now_v7())
}

#[test]
fn a_copy_a_dead_run_left_is_removed_beside_the_configuration_and_beside_a_token() {
	let fx = Fx::new();
	let elsewhere = tempfile::tempdir().expect("tempdir");
	let tokens = elsewhere.path().canonicalize().expect("canonical");
	private(&tokens.join("dns.token"), "dns-token-value\n");
	fx.write(
		"hook-value",
		&tokens.join("dns.token"),
		&fx.storage("server.key"),
	);
	let old = Duration::from_secs(7200);
	let dead = [fx.path(&staged()), tokens.join(staged())];
	let kept = [
		tokens.join(format!(".secret.{}.tmp", uuid::Uuid::now_v7())),
		tokens.join(".service.notes.tmp"),
		tokens.join("notes.tmp"),
		tokens.join(format!(".service-recovery.{}.bak", uuid::Uuid::now_v7())),
	];
	for path in dead.iter().chain(&kept) {
		left(path, old);
	}
	let young = tokens.join(staged());
	left(&young, Duration::ZERO);

	rewrite(&fx.config_path(), Mode::Seal, true).expect("dry run");
	assert!(dead.iter().all(|path| path.exists()), "{dead:?}");

	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert!(!dead.iter().any(|path| path.exists()), "{dead:?}");
	assert!(kept.iter().all(|path| path.exists()), "{kept:?}");
	assert!(young.exists());
}

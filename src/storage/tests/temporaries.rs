//! The temporary files a killed write left are removed at start, by name and
//! by age, only where the server writes them.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const ID: &str = "01900000-0000-7000-8000-000000000001";

/// Write `relative` under `root`, last modified `age` ago.
fn write(root: &Path, relative: &str, age: Duration) -> PathBuf {
	let path = root.join(relative);
	std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
	std::fs::write(&path, b"part").expect("write");
	std::fs::File::options()
		.write(true)
		.open(&path)
		.expect("open")
		.set_modified(SystemTime::now() - age)
		.expect("set the age");
	path
}

const OLD: Duration = Duration::from_secs(7_200);

/// A time two hours on: a file written now is then old, whatever its
/// modification time says.
fn later() -> SystemTime {
	SystemTime::now() + OLD
}

#[test]
fn old_temporary_files_of_every_writer_are_removed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	let left: Vec<PathBuf> = [
		format!(".accounts.toml.{ID}.tmp"),
		format!("dkim-rotation.json.{ID}.tmp"),
		format!("accounts/alice/new/{ID}.flags.{ID}.tmp"),
		"accounts/alice/.uidnext.0190000000007000800000000000000a.tmp".to_string(),
		format!("evidence/chain/{ID}.tmp"),
		"mta-sts/.mta-sts-0190000000007000800000000000000a.tmp".to_string(),
		"suppression/.tmp/marker-000102030405060708090a0b0c0d0e0f".to_string(),
		format!("keys/dkim/example.org/.ed25519.pem.{ID}.new"),
	]
	.iter()
	.map(|relative| write(root, relative, OLD))
	.collect();

	assert_eq!(
		crate::storage::sweep_temporaries_at(root, later()),
		left.len() as u64
	);
	for path in left {
		assert!(!path.exists(), "{}", path.display());
	}
}

#[test]
fn reusable_temporary_names_are_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	let kept: Vec<PathBuf> = [
		"suppression/tenants/map.4242.tmp",
		".rekey-journal.json.tmp",
		"clamd-health.json.tmp",
		"dkim-rotate.tmp",
		"dkim-rotation.json.tmp",
		"acme/renew.tmp",
		"dns-tlsa/state.json.new",
		"accounts/alice/.vacation/.fill.tmp",
		"accounts/alice/.metadata-server.tmp",
		"accounts/alice/folders/Work/.metadata.tmp",
		".epistle-restore-4242-0",
		"accounts/alice/folders/Work/.epistle-restore-4242-17",
	]
	.iter()
	.map(|relative| write(root, relative, OLD))
	.collect();

	assert_eq!(crate::storage::sweep_temporaries_at(root, later()), 0);
	for path in kept {
		assert!(path.exists(), "{}", path.display());
	}
}

#[test]
fn a_young_file_another_name_or_another_folder_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	let just_young = Duration::from_secs(3_500);
	let mut kept = vec![write(root, &format!("accounts.toml.{ID}.tmp"), just_young)];
	for relative in [
		"accounts.toml".to_string(),
		"notes.tmp".to_string(),
		".epistle-restore-notes".to_string(),
		format!("accounts/alice/new/{ID}.eml"),
		format!("accounts/alice/dav/files/report.{ID}.tmp"),
		format!("compose/compose.yaml.{ID}.tmp"),
		format!("operator/notes.{ID}.tmp"),
		"renew.tmp".to_string(),
		"accounts/alice/clamd-health.json.tmp".to_string(),
		"keys/dkim/example.org/.ed25519.pem.new".to_string(),
	] {
		kept.push(write(root, &relative, OLD));
	}

	assert_eq!(crate::storage::sweep_temporaries(root), 0);
	for path in kept {
		assert!(path.exists(), "{}", path.display());
	}
}

#[test]
fn a_folder_named_dav_inside_a_mailbox_is_still_swept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let left = write(
		dir.path(),
		&format!("accounts/alice/folders/dav/new/x.{ID}.tmp"),
		OLD,
	);

	assert_eq!(crate::storage::sweep_temporaries_at(dir.path(), later()), 1);
	assert!(!left.exists());
}

#[cfg(unix)]
#[test]
fn a_linked_folder_is_not_followed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path().join("data");
	std::fs::create_dir_all(&root).expect("mkdir");
	let kept = write(dir.path(), &format!("outside/x.{ID}.tmp"), OLD);
	std::os::unix::fs::symlink(dir.path().join("outside"), root.join("accounts")).expect("link");

	assert_eq!(crate::storage::sweep_temporaries(&root), 0);
	assert!(kept.exists());
}

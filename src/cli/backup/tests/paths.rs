use super::*;
use crate::cli::backup::restore_stage::STAGING_DIR;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

fn config_for(data_dir: &Path) -> Config {
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
		data_dir
	))
	.expect("config")
}

fn restore_entry(data_dir: &Path, name: &str, mode: u32) -> (ExitCode, Vec<u8>) {
	let archive = tar_gz(&[
		("data/first".into(), 0o600, b"first".to_vec()),
		(name.into(), mode, b"replacement".to_vec()),
	])
	.expect("archive");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&config_for(data_dir),
		&archive,
		true,
		false,
		&mut out,
		&mut status,
	);
	(exit, out)
}

fn rejects_name(name: &str) {
	let root = tempfile::tempdir_in(std::env::current_dir().expect("cwd")).expect("tempdir");
	let data_dir = root.path().join("data");
	std::fs::create_dir(&data_dir).expect("data dir");
	let outside = root.path().join("x");
	std::fs::write(&outside, b"unchanged").expect("outside sentinel");
	let destination = data_dir.join(name.strip_prefix("data/").unwrap_or(name));
	let state = |path: &Path| {
		std::fs::symlink_metadata(path)
			.ok()
			.map(|metadata| (metadata.ino(), metadata.len(), metadata.mode()))
	};
	let before = state(&destination);
	let (exit, out) = restore_entry(&data_dir, name, 0o600);
	assert!(
		!data_dir.join("first").exists(),
		"invalid archive names must be rejected before any file is written"
	);
	assert_eq!(exit, ExitCode::FAILURE, "invalid name must fail restore");
	assert!(out.is_empty(), "failed restore must emit no success line");
	assert_eq!(
		state(&destination),
		before,
		"invalid name must leave its destination unchanged"
	);
	assert!(
		std::fs::read(outside).expect("sentinel") == b"unchanged",
		"restore must leave files outside data_dir unchanged"
	);
	assert_eq!(std::fs::read_dir(data_dir).expect("entries").count(), 0);
}

macro_rules! invalid_names {
	($($test:ident: $name:literal),* $(,)?) => {
		$(#[test]
		fn $test() {
			rejects_name($name);
		})*
	};
}

invalid_names! {
	restore_rejects_parent_component: "data/../x",
	restore_rejects_repeated_separator: "data//abs",
	restore_rejects_absolute_name: "/etc/x",
	restore_rejects_current_component: "data/./x",
	restore_rejects_empty_relative_path: "data/",
	restore_rejects_trailing_separator: "data/x/",
	restore_rejects_unknown_name: "x",
}

fn rejects_symlink(ancestor: bool) {
	let root = tempfile::tempdir_in(std::env::current_dir().expect("cwd")).expect("tempdir");
	let data_dir = root.path().join("data");
	let outside = root.path().join("outside");
	std::fs::create_dir(&data_dir).expect("data dir");
	std::fs::create_dir(&outside).expect("outside dir");
	let sentinel = outside.join("x");
	std::fs::write(&sentinel, b"unchanged").expect("sentinel");
	let (link, target, name) = if ancestor {
		(data_dir.join("link"), outside, "data/link/x")
	} else {
		(data_dir.join("x"), sentinel.clone(), "data/x")
	};
	symlink(target, &link).expect("symlink");
	let (exit, out) = restore_entry(&data_dir, name, 0o600);
	assert!(
		!data_dir.join("first").exists(),
		"symlinks must be rejected before any file is written"
	);
	assert_eq!(exit, ExitCode::FAILURE, "symlink must fail restore");
	assert!(out.is_empty(), "failed restore must emit no success line");
	assert!(
		std::fs::read(sentinel).expect("sentinel") == b"unchanged",
		"restore must leave the symlink target unchanged"
	);
	assert!(std::fs::symlink_metadata(link).expect("link").is_symlink());
}

#[test]
fn restore_rejects_symlink_ancestor() {
	rejects_symlink(true);
}

#[test]
fn restore_rejects_symlink_destination() {
	rejects_symlink(false);
}

#[test]
fn restore_strips_special_mode_bits() {
	let root = tempfile::tempdir_in(std::env::current_dir().expect("cwd")).expect("tempdir");
	let data_dir = root.path().join("data");
	let (exit, out) = restore_entry(&data_dir, "data/key", 0o7600);
	assert_eq!(exit, ExitCode::SUCCESS);
	assert!(
		out == b"restored 2 entries\n",
		"restore must report two entries"
	);
	assert_eq!(
		std::fs::metadata(data_dir.join("key"))
			.expect("key")
			.permissions()
			.mode()
			& 0o7777,
		0o600,
		"restore must strip setuid, setgid and sticky bits"
	);
}

#[test]
fn restore_replaces_files_without_writing_through_hardlinks() {
	let root = tempfile::tempdir_in(std::env::current_dir().expect("cwd")).expect("tempdir");
	let data_dir = root.path().join("data");
	std::fs::create_dir(&data_dir).expect("data dir");
	let outside = root.path().join("outside");
	std::fs::write(&outside, b"unchanged").expect("outside");
	std::fs::hard_link(&outside, data_dir.join("x")).expect("hardlink");
	let (exit, _) = restore_entry(&data_dir, "data/x", 0o600);
	assert_eq!(exit, ExitCode::SUCCESS);
	assert!(
		std::fs::read(outside).expect("outside") == b"unchanged",
		"restore must replace the destination inode without changing outside hardlinks"
	);
	assert!(std::fs::read(data_dir.join("x")).expect("restored") == b"replacement");
	assert_eq!(std::fs::read_dir(data_dir).expect("entries").count(), 2);
}

/// The folder a restore keeps its copy of the archive in is not data: a backup
/// leaves it out, and archives the files beside it.
#[test]
fn backup_leaves_the_restore_staging_folder_out() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let staging = data_dir.join(STAGING_DIR);
	std::fs::create_dir_all(&staging).expect("staging folder");
	std::fs::write(staging.join(".epistle-restore-1-0"), b"credentials").expect("copy");
	std::fs::create_dir_all(data_dir.join("accounts")).expect("accounts");
	std::fs::write(data_dir.join("accounts/kept"), b"kept").expect("kept");
	let names: Vec<String> = collect_files(&data_dir)
		.expect("collect")
		.into_iter()
		.map(|(name, _, _)| name)
		.collect();
	assert_eq!(names, vec!["data/accounts/kept".to_string()]);
}

/// The folder of a moved account, as a member of an archive.
const MOVED: &str = "data/accounts/by-id/018f2f4e-1111-7222-8333-444455556666";

#[test]
fn backup_stores_the_mark_and_the_record_of_a_moved_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let folder = dir.path().join(MOVED);
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(data_dir.join("accounts/by-id/.by-id"), b"").expect("mark");
	std::fs::write(folder.join(".account-name"), b"alice\n").expect("record");
	symlink(
		"by-id/018f2f4e-1111-7222-8333-444455556666",
		data_dir.join("accounts/alice"),
	)
	.expect("name");
	let names: Vec<String> = collect_files(&data_dir)
		.expect("collect")
		.into_iter()
		.map(|(name, _, _)| name)
		.collect();
	assert!(
		names.contains(&"data/accounts/by-id/.by-id".to_string()),
		"{names:?}"
	);
	assert!(
		names.contains(&format!("{MOVED}/.account-name")),
		"{names:?}"
	);
}

#[test]
fn restore_refuses_a_moved_folder_that_no_account_could_reach() {
	let mark = "data/accounts/by-id/.by-id".to_string();
	let record = format!("{MOVED}/.account-name");
	let mail = format!("{MOVED}/new/m.eml");
	for present in [vec![], vec![mark.clone()], vec![record.clone()]] {
		let root = tempfile::tempdir().expect("tempdir");
		let data_dir = root.path().join("data");
		let entries: Vec<_> = present
			.iter()
			.chain([&mail])
			.map(|name| (name.clone(), 0o600, b"alice\n".to_vec()))
			.collect();
		let archive = tar_gz(&entries).expect("archive");
		for dry_run in [true, false] {
			let mut out = Vec::new();
			let mut status = Vec::new();
			let exit = run_restore(
				&config_for(&data_dir),
				&archive,
				false,
				dry_run,
				&mut out,
				&mut status,
			);
			let status = String::from_utf8(status).expect("utf8");
			assert_ne!(exit, ExitCode::SUCCESS, "{present:?}: {status}");
			assert!(!data_dir.join("accounts/by-id").exists());
		}
	}
}

#[test]
fn restore_refuses_a_set_aside_folder_with_no_record_of_its_name() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let mail = format!("{MOVED}.aside-018f2f4e-2222-7222-8333-444455556666/new/m.eml");
	let entries: Vec<_> = ["data/accounts/by-id/.by-id".to_string(), mail]
		.into_iter()
		.map(|name| (name, 0o600, b"mail".to_vec()))
		.collect();
	let archive = tar_gz(&entries).expect("archive");
	for dry_run in [true, false] {
		let mut out = Vec::new();
		let mut status = Vec::new();
		let exit = run_restore(
			&config_for(&data_dir),
			&archive,
			false,
			dry_run,
			&mut out,
			&mut status,
		);
		let status = String::from_utf8(status).expect("utf8");
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		assert!(!data_dir.join("accounts/by-id").exists());
	}
}

#[test]
fn restore_refuses_mail_under_a_folder_that_no_identifier_names() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let entries: Vec<_> = [
		"data/accounts/by-id/.by-id",
		"data/accounts/by-id/stray/new/m.eml",
	]
	.into_iter()
	.map(|name| (name.to_string(), 0o600, b"mail".to_vec()))
	.collect();
	let archive = tar_gz(&entries).expect("archive");
	for dry_run in [true, false] {
		let mut out = Vec::new();
		let mut status = Vec::new();
		let exit = run_restore(
			&config_for(&data_dir),
			&archive,
			false,
			dry_run,
			&mut out,
			&mut status,
		);
		let status = String::from_utf8(status).expect("utf8");
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		assert!(!data_dir.join("accounts/by-id").exists());
	}
}

#[test]
fn restore_refuses_a_folder_recorded_under_a_name_that_has_another() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let linked = "018f2f4e-3333-7222-8333-444455556666";
	std::fs::create_dir_all(data_dir.join("accounts/by-id").join(linked)).expect("folder");
	std::fs::write(data_dir.join("accounts/by-id/.by-id"), "").expect("mark");
	let kept = data_dir.join("accounts/by-id").join(linked).join("old.eml");
	std::fs::write(&kept, "old").expect("mail");
	symlink(format!("by-id/{linked}"), data_dir.join("accounts/alice")).expect("link");
	let entries: Vec<_> = [
		("data/accounts/by-id/.by-id".to_string(), ""),
		(format!("{MOVED}/.account-name"), "alice\n"),
		(format!("{MOVED}/new/m.eml"), "mail"),
	]
	.into_iter()
	.map(|(name, body)| (name, 0o600, body.as_bytes().to_vec()))
	.collect();
	let archive = tar_gz(&entries).expect("archive");
	for dry_run in [true, false] {
		let mut out = Vec::new();
		let mut status = Vec::new();
		let exit = run_restore(
			&config_for(&data_dir),
			&archive,
			true,
			dry_run,
			&mut out,
			&mut status,
		);
		let status = String::from_utf8(status).expect("utf8");
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		let folder = MOVED.strip_prefix("data/").expect("under data");
		assert!(!data_dir.join(folder).exists());
		let link = std::fs::read_link(data_dir.join("accounts/alice")).expect("link");
		assert_eq!(link, Path::new("by-id").join(linked));
		assert_eq!(std::fs::read_to_string(&kept).expect("mail"), "old");
	}
}

/// Another folder than the one of `MOVED`, as a moved account has it.
const OTHER: &str = "018f2f4e-3333-7222-8333-444455556666";

/// A data directory where `alice` was moved to the folder `id`, with one
/// message in it.
fn moved_alice(data_dir: &Path, id: &str) -> PathBuf {
	let folder = data_dir.join("accounts/by-id").join(id);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(data_dir.join("accounts/by-id/.by-id"), "").expect("mark");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("record");
	std::fs::write(folder.join("new/old.eml"), "old").expect("mail");
	symlink(format!("by-id/{id}"), data_dir.join("accounts/alice")).expect("link");
	folder
}

/// The account [`moved_alice`] made under `id` is as it was.
fn assert_alice_untouched(data_dir: &Path, id: &str) {
	let link = std::fs::read_link(data_dir.join("accounts/alice")).expect("link");
	assert_eq!(link, Path::new("by-id").join(id));
	let folder = data_dir.join("accounts/by-id").join(id);
	let read = |file: &str| std::fs::read_to_string(folder.join(file)).expect("kept file");
	assert_eq!(read(".account-name"), "alice\n");
	assert_eq!(read("new/old.eml"), "old");
}

fn restore_of(
	data_dir: &Path,
	entries: &[(&str, &str)],
	force: bool,
	dry_run: bool,
) -> (ExitCode, String) {
	let entries: Vec<_> = entries
		.iter()
		.map(|(name, body)| (name.to_string(), 0o600, body.as_bytes().to_vec()))
		.collect();
	let archive = tar_gz(&entries).expect("archive");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&config_for(data_dir),
		&archive,
		force,
		dry_run,
		&mut out,
		&mut status,
	);
	(exit, String::from_utf8(status).expect("utf8"))
}

#[test]
fn restore_refuses_a_folder_whose_record_is_not_whole() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	moved_alice(&data_dir, OTHER);
	let record = format!("{MOVED}/.account-name");
	let mail = format!("{MOVED}/new/m.eml");
	let entries = [
		("data/accounts/by-id/.by-id", ""),
		(record.as_str(), "alice"),
		(mail.as_str(), "mail"),
	];
	for dry_run in [true, false] {
		let (exit, status) = restore_of(&data_dir, &entries, true, dry_run);
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		let folder = MOVED.strip_prefix("data/").expect("under data");
		assert!(!data_dir.join(folder).exists());
		assert_alice_untouched(&data_dir, OTHER);
	}
}

#[test]
fn restore_takes_the_mark_of_the_data_directory_for_mail_under_no_identifier() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	moved_alice(&data_dir, OTHER);
	let entries = [("data/accounts/by-id/stray/new/m.eml", "mail")];
	for dry_run in [true, false] {
		let (exit, status) = restore_of(&data_dir, &entries, true, dry_run);
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		assert!(!data_dir.join("accounts/by-id/stray").exists());
		assert_alice_untouched(&data_dir, OTHER);
	}
}

#[test]
fn restore_without_force_refuses_a_live_moved_account() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let folder = moved_alice(&data_dir, OTHER);
	for dry_run in [true, false] {
		let entries = [("data/first", "first")];
		let (exit, status) = restore_of(&data_dir, &entries, false, dry_run);
		assert_ne!(exit, ExitCode::SUCCESS, "{status}");
		assert!(status.contains("already holds account data"), "{status}");
		assert!(!data_dir.join("first").exists());
		assert_eq!(
			std::fs::read_link(data_dir.join("accounts/alice")).expect("link"),
			Path::new("by-id").join(OTHER)
		);
		assert_eq!(
			std::fs::read(folder.join("new/old.eml")).expect("old"),
			b"old"
		);
		assert_eq!(
			std::fs::read_dir(data_dir.join("accounts/by-id"))
				.expect("folders")
				.count(),
			2
		);
	}
}

#[test]
fn restore_with_force_lays_an_account_over_its_own_folder() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let id = MOVED.rsplit('/').next().expect("id");
	moved_alice(&data_dir, id);
	let record = format!("{MOVED}/.account-name");
	let mail = format!("{MOVED}/new/m.eml");
	let entries = [
		("data/accounts/by-id/.by-id", ""),
		(record.as_str(), "alice\n"),
		(mail.as_str(), "mail"),
	];
	for dry_run in [true, false] {
		let (exit, status) = restore_of(&data_dir, &entries, true, dry_run);
		assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	}
	assert!(data_dir.join("accounts/alice").is_symlink());
	assert_eq!(
		std::fs::read(data_dir.join("accounts/alice/new/m.eml")).expect("through the link"),
		b"mail"
	);
}

#[test]
fn a_backup_takes_the_identifier_registry() {
	let root = tempfile::tempdir().expect("tempdir");
	std::fs::write(root.path().join("account-ids.toml"), "").expect("registry");
	let files = crate::cli::backup::collect::collect_files(root.path()).expect("files");
	assert!(
		files
			.iter()
			.any(|(name, _, _)| name.ends_with("account-ids.toml"))
	);
}

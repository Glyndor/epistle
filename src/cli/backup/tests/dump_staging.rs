//! The copy of the database dump a restore keeps while it reads the archive: it
//! lives in the staging folder of the restore, with mode `0600`, and it is
//! removed when the restore returns, failure included.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::cli::backup::restore_stage;

/// The permission bits of `path`.
fn mode_of(path: &std::path::Path) -> u32 {
	std::fs::metadata(path)
		.expect("metadata")
		.permissions()
		.mode()
		& 0o777
}

#[test]
fn the_dump_copy_is_kept_in_the_staging_folder_with_mode_0600() {
	let data = tempfile::tempdir().expect("tempdir");
	let (staged, file) = restore_stage::scratch_in_staging(data.path()).expect("scratch");
	drop(file);
	let folder = data.path().join(restore_stage::STAGING_DIR);
	assert_eq!(staged.path.parent(), Some(folder.as_path()));
	assert_eq!(mode_of(&staged.path), 0o600);
	assert_eq!(mode_of(&folder), 0o700);
}

/// An archive whose `database.sql` has no closing marker is refused by the
/// restore after the dump copy was made. The copy and its folder are removed
/// when the restore returns.
#[test]
fn the_dump_copy_is_removed_when_the_restore_fails() {
	let mut tar = tar_format::Writer::new(Vec::new(), None).expect("writer");
	tar.member("database.sql", 0o600, 9, &mut &b"select 1;"[..])
		.expect("member");
	let tar = tar.finish().expect("end marker");
	let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
	encoder.write_all(&tar).expect("compress");
	let archive = encoder.finish().expect("finish");

	let target = tempfile::tempdir().expect("tempdir");
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		target.path()
	))
	.expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, true, false, &mut out, &mut status);
	assert_eq!(
		exit,
		ExitCode::FAILURE,
		"a dump without its marker is refused"
	);
	assert!(
		!target.path().join(restore_stage::STAGING_DIR).exists(),
		"the dump copy and its folder are removed"
	);
}

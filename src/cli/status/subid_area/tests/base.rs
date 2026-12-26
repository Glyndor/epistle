//! Tests for the subordinate id check, on fixture tables only: the host's
//! /etc/subuid and /etc/subgid are never read here.

use std::path::Path;

use super::{Level, check_files};

/// Write the two tables into `dir` and run the check on them.
fn run(dir: &Path, subuid: &str, subgid: &str) -> super::AreaReport {
	let uid = dir.join("subuid");
	let gid = dir.join("subgid");
	std::fs::write(&uid, subuid).expect("write subuid");
	std::fs::write(&gid, subgid).expect("write subgid");
	check_files(&uid, &gid, &dir.join("journal"), &dir.join("legacy"))
}

/// The detail of the item named `name`.
fn detail<'a>(report: &'a super::AreaReport, name: &str) -> (&'a str, Level) {
	let item = report
		.items
		.iter()
		.find(|item| item.name == name)
		.unwrap_or_else(|| panic!("no {name} item in {report:?}"));
	(item.detail.as_str(), item.status)
}

#[test]
fn an_overlap_fails_and_names_the_other_user_and_the_shared_interval() {
	let dir = tempfile::tempdir().expect("tempdir");
	let table = "jaroc:100000:65536\nglyndor-epistle:150000:65536\n";
	let report = run(dir.path(), table, "glyndor-epistle:165536:65536\n");
	assert_eq!(report.status, Level::Fail, "{report:?}");
	assert_eq!(
		detail(&report, "subuid"),
		(
			"glyndor-epistle 150000-215535 overlaps jaroc at 150000-165535",
			Level::Fail
		)
	);
	assert_eq!(
		detail(&report, "subgid"),
		(
			"glyndor-epistle 165536-231071, no other account maps these ids",
			Level::Ok
		)
	);
	assert_eq!(
		report.detail,
		"subuid: glyndor-epistle 150000-215535 overlaps jaroc at 150000-165535"
	);
}

#[test]
fn every_overlapping_user_is_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	let table =
		"glyndor-epistle:100000:65536\nalice:90000:20000\nbob:160000:10\ncarol:165536:65536\n";
	let report = run(dir.path(), table, table);
	assert_eq!(
		detail(&report, "subgid"),
		(
			"glyndor-epistle 100000-165535 overlaps alice at 100000-109999, bob at 160000-160009",
			Level::Fail
		)
	);
}

#[test]
fn disjoint_ranges_are_ok() {
	let dir = tempfile::tempdir().expect("tempdir");
	let table = "jaroc:100000:65536\nglyndor-epistle:165536:65536\n";
	let report = run(dir.path(), table, table);
	assert_eq!(report.status, Level::Ok, "{report:?}");
	assert_eq!(
		report.detail,
		"glyndor-epistle 165536-231071 in subuid and subgid, no other account maps these ids"
	);
}

#[test]
fn a_missing_range_warns() {
	let dir = tempfile::tempdir().expect("tempdir");
	let report = run(dir.path(), "jaroc:100000:65536\n", "");
	assert_eq!(report.status, Level::Warn, "{report:?}");
	assert_eq!(
		detail(&report, "subuid"),
		(
			"glyndor-epistle has no range: rootless Podman cannot start its containers",
			Level::Warn
		)
	);
	let absent = check_files(
		&dir.path().join("none-uid"),
		&dir.path().join("none-gid"),
		&dir.path().join("none-journal"),
		&dir.path().join("none-legacy"),
	);
	assert_eq!(absent.status, Level::Warn, "{absent:?}");
	assert_eq!(
		detail(&absent, "subgid"),
		(
			"glyndor-epistle has no range: rootless Podman cannot start its containers",
			Level::Warn
		)
	);
}

#[test]
fn a_cut_move_fails_the_check_and_names_its_journal() {
	let dir = tempfile::tempdir().expect("tempdir");
	let table = "jaroc:100000:65536\nglyndor-epistle:165536:65536\n";
	std::fs::write(dir.path().join("journal"), "subuid 100000 165536 65536\n").expect("write");
	let report = run(dir.path(), table, table);
	assert_eq!(report.status, Level::Fail, "{report:?}");
	let (detail, level) = detail(&report, "journal");
	assert_eq!(level, Level::Fail);
	assert!(detail.contains("cut short"), "{detail}");
	assert!(detail.contains("move-subids"), "{detail}");
}

#[test]
fn an_earlier_journal_is_reported_and_not_read() {
	let dir = tempfile::tempdir().expect("tempdir");
	let table = "jaroc:100000:65536\nglyndor-epistle:165536:65536\n";
	let legacy = dir.path().join("legacy");
	std::fs::write(&legacy, "subuid 100000 165536 65536\n").expect("write");
	std::fs::write(dir.path().join("subuid"), table).expect("write");
	std::fs::write(dir.path().join("subgid"), table).expect("write");
	let report = check_files(
		&dir.path().join("subuid"),
		&dir.path().join("subgid"),
		&dir.path().join("journal"),
		&legacy,
	);
	assert_eq!(report.status, Level::Warn, "{report:?}");
	let (detail, level) = detail(&report, "journal");
	assert_eq!(level, Level::Warn);
	assert!(detail.contains("not read"), "{detail}");
}

#[test]
fn a_cut_move_is_named_in_the_summary_when_the_tables_are_healthy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let table = "jaroc:100000:65536\nglyndor-epistle:165536:65536\n";
	std::fs::write(dir.path().join("journal"), "subuid 100000 165536 65536\n").expect("write");
	let report = run(dir.path(), table, table);
	assert!(report.detail.starts_with("journal: "), "{}", report.detail);
	assert!(report.detail.contains("cut short"), "{}", report.detail);
}

#[test]
fn a_journal_that_cannot_be_looked_at_is_a_warning_not_silence() {
	// SAFETY: geteuid takes no arguments and cannot fail.
	if unsafe { libc::geteuid() } == 0 {
		println!("skipped: root enters any directory");
		return;
	}
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let table = "jaroc:100000:65536\nglyndor-epistle:165536:65536\n";
	let locked = dir.path().join("locked");
	std::fs::create_dir(&locked).expect("mkdir");
	std::fs::write(locked.join("journal"), "subuid 100000 165536 65536\n").expect("write");
	run(dir.path(), table, table);
	std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	let report = check_files(
		&dir.path().join("subuid"),
		&dir.path().join("subgid"),
		&locked.join("journal"),
		&dir.path().join("legacy"),
	);
	std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("chmod");
	let (detail, level) = detail(&report, "journal");
	assert_eq!(level, Level::Warn, "{report:?}");
	assert!(detail.contains("cannot check"), "{detail}");
}

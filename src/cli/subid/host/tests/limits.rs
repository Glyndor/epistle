//! Tests for reading the limits of a move from the system's files: an unset
//! range takes its default, the last line of a key wins, the real ids are the
//! third field of each entry, and a passwd or group file that cannot be read
//! is an error, not an empty list.

use super::super::limits::{def, from_tables, read_required, third_fields};

#[test]
fn a_set_range_is_read_and_an_unset_one_takes_its_default() {
	let defs = "# SUB_UID_MIN 1\nSUB_UID_MIN\t200000\nSUB_UID_MAX 300000\n";
	assert_eq!(def(defs, "SUB_UID_MIN", 100_000), 200_000);
	assert_eq!(def(defs, "SUB_UID_MAX", 600_100_000), 300_000);
	assert_eq!(
		def(defs, "SUB_GID_MIN", 100_000),
		100_000,
		"an unset key takes the default"
	);
}

#[test]
fn the_last_line_that_sets_a_key_wins() {
	let defs = "SUB_UID_MIN 200000\nSUB_UID_MIN 300000\n";
	assert_eq!(def(defs, "SUB_UID_MIN", 100_000), 300_000);
}

#[test]
fn without_login_defs_the_ranges_are_shadows_defaults() {
	let limits = from_tables("", "", "");
	assert_eq!(limits.uid, (100_000, 600_100_000));
	assert_eq!(limits.gid, (100_000, 600_100_000));
	assert!(limits.real.is_empty());
}

#[test]
fn the_real_ids_are_the_third_field_of_each_entry() {
	let passwd = "root:x:0:0:root:/root:/bin/sh\n\
		glyndor-epistle:x:990:990::/var/lib/glyndor/epistle:/usr/sbin/nologin\n\
		not an entry\n";
	assert_eq!(third_fields(passwd).collect::<Vec<_>>(), vec![0, 990]);
	let limits = from_tables("", passwd, "staff:x:50:\n");
	assert_eq!(limits.real, vec![0, 990, 50]);
}

#[test]
fn a_missing_or_unreadable_table_is_an_error_not_an_empty_list() {
	let dir = tempfile::tempdir().unwrap();
	let missing = dir.path().join("passwd");
	let path = missing.to_str().unwrap();
	let error = read_required(path).expect_err("a missing passwd is refused");
	assert!(error.contains(path), "{error}");
	std::fs::write(&missing, "root:x:0:0::/root:/bin/sh\n").unwrap();
	assert!(read_required(path).is_ok());
	let unreadable = dir.path().join("dir-as-file");
	std::fs::create_dir(&unreadable).unwrap();
	assert!(read_required(unreadable.to_str().unwrap()).is_err());
}

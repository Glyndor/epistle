//! A file archived with the length it was listed at: a file cut short by its
//! read is archived with the bytes it still has, and a file that grew after
//! the listing is cut at the listed length.

use super::helpers::*;
use crate::cli::backup::collect::{Plan, Planned};
use crate::cli::backup::create::write_archive;
use crate::cli::backup::tar_format::{member_len, recorded_size};

/// A plan of one file `a.bin` in `dir`, listed at `listed` bytes.
fn plan_of(dir: &std::path::Path, listed: u64) -> Plan {
	let root = dir.canonicalize().expect("canonical");
	Plan {
		files: vec![Planned {
			name: "data/a.bin".to_string(),
			mode: 0o600,
			path: root.join("a.bin"),
			len: listed,
		}],
		root,
		vanished: 0,
	}
}

/// Archive `plan` and read the members back.
fn archive(plan: &Plan) -> Vec<(String, Vec<u8>)> {
	let recorded = recorded_size(member_len("data/a.bin", plan.files[0].len));
	let mut out = Vec::new();
	write_archive(&mut out, plan, None, recorded).expect("the backup still succeeds");
	read_tar(&gunzip(&out))
}

#[test]
fn a_file_cut_short_after_it_was_listed_is_archived_with_the_bytes_it_has() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("a.bin"), b"abcd").expect("write");
	let members = archive(&plan_of(dir.path(), 10));
	assert_eq!(members, vec![("data/a.bin".to_string(), b"abcd".to_vec())]);
}

#[test]
fn a_file_that_grew_after_it_was_listed_is_cut_at_the_listed_length() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("a.bin"), b"alphabravo").expect("write");
	let members = archive(&plan_of(dir.path(), 5));
	assert_eq!(members, vec![("data/a.bin".to_string(), b"alpha".to_vec())]);
}

//! What `backup verify` refuses, held to what a restore refuses.

use super::*;
use crate::cli::backup::gunzip::MAX_EXPANDED;
use crate::cli::backup::restore_listing::{MAX_MEMBERS, MAX_NAME_BYTES, inspect};
use crate::cli::backup::restore_stage::stage;
use crate::cli::backup::tar_format::tar_gz;
use crate::cli::backup::verify::check_with_cap;
use crate::util::path_component::StateFile;

fn archive_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
	let entries: Vec<_> = entries
		.iter()
		.map(|(name, data)| (name.to_string(), 0o600, data.to_vec()))
		.collect();
	tar_gz(&entries).expect("archive")
}

fn verified(archive: &[u8]) -> (ExitCode, String) {
	let mut out = Vec::new();
	let exit = crate::cli::backup::verify(archive, None, true, &mut out);
	(exit, String::from_utf8(out).expect("utf8"))
}

fn refusal(archive: &[u8]) -> String {
	match check_with_cap(archive, None, MAX_EXPANDED, MAX_MEMBERS, MAX_NAME_BYTES) {
		Ok(_) => panic!("the archive was reported whole"),
		Err(error) => error.to_string(),
	}
}

#[test]
fn an_archive_without_a_size_is_held_to_its_ratio_while_it_is_read() {
	let zeros = vec![0u8; 96 << 20];
	let mut archive = archive_of(&[("data/big", &zeros)]);
	assert!(archive.len() < 1 << 20, "{} bytes", archive.len());
	assert_eq!(verified(&archive).0, ExitCode::FAILURE);
	// Without its trailer the archive is also cut short, which only reading
	// all of it would find: the limit has to stop the reading before that.
	archive.truncate(archive.len() - 8);
	let error = refusal(&archive);
	assert!(error.contains("expands past"), "{error}");
}

#[test]
fn a_dump_without_its_closing_marker_is_refused() {
	let archive = archive_of(&[("database.sql", b"CREATE TABLE t ();\n")]);
	assert_eq!(verified(&archive), (ExitCode::FAILURE, String::new()));
	let error = refusal(&archive);
	assert!(
		error.contains("database.sql does not end with the pg_dump closing marker"),
		"{error}"
	);
}

#[test]
fn a_member_outside_the_data_directory_is_refused() {
	for name in ["../escape", "/etc/passwd"] {
		let archive = archive_of(&[(name, b"x")]);
		assert_eq!(verified(&archive).0, ExitCode::FAILURE, "{name}");
	}
}

#[test]
fn an_archive_without_members_is_refused() {
	let archive = archive_of(&[]);
	assert_eq!(refusal(&archive), "archive is empty");
}

#[test]
fn a_dump_with_its_marker_and_a_data_file_is_reported_whole() {
	let archive = archive_of(&[
		(
			"database.sql",
			b"--\n-- PostgreSQL database dump complete\n--\n\n",
		),
		("data/file", b"x"),
	]);
	let (exit, report) = verified(&archive);
	assert_eq!(exit, ExitCode::SUCCESS);
	let report: serde_json::Value = serde_json::from_str(&report).expect("json");
	assert_eq!(
		report,
		serde_json::json!({ "encrypted": false, "entries": 2, "database": true })
	);
}

#[test]
fn a_changed_gzip_checksum_is_refused() {
	let mut archive = archive_of(&[("data/file", b"x")]);
	assert_eq!(verified(&archive).0, ExitCode::SUCCESS);
	let checksum = archive.len() - 8;
	archive[checksum] ^= 1;
	assert_eq!(verified(&archive).0, ExitCode::FAILURE);
}

#[test]
fn bytes_after_the_last_chunk_are_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let sealed = seal(&archive_of(&[("data/file", b"x")]), &recipient);
	let identity_key = Identity::load(&identity).expect("identity");
	for extra in [1, 8] {
		let mut longer = sealed.clone();
		longer.resize(sealed.len() + extra, 0);
		assert!(unseal(&longer, &identity).is_err(), "{extra}");
		let mut out = Vec::new();
		assert_eq!(
			crate::cli::backup::verify(&longer[..], Some(&identity_key), true, &mut out),
			ExitCode::FAILURE,
			"{extra}"
		);
	}
}

/// What a restore of `archive` makes of it, read through its own staged copy.
fn restored(archive: &[u8], max_members: usize) -> io::Result<()> {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let staged = stage(&mut &archive[..], &data).expect("stage");
	let reader = staged.reader(None, MAX_EXPANDED)?;
	inspect(reader, &data, false, max_members, MAX_NAME_BYTES).map(|_| ())
}

#[test]
fn verify_and_restore_refuse_the_same_count_of_members() {
	let archive = archive_of(&[("data/a", b"x"), ("data/b", b"x"), ("data/c", b"x")]);
	let said = |result: io::Result<()>| result.expect_err("over the cap").to_string();
	let verified =
		said(check_with_cap(&archive[..], None, MAX_EXPANDED, 2, MAX_NAME_BYTES).map(|_| ()));
	assert_eq!(verified, said(restored(&archive, 2)));
	assert!(verified.contains("more than 2 members"), "{verified}");
	check_with_cap(&archive[..], None, MAX_EXPANDED, 3, MAX_NAME_BYTES).expect("at the cap");
	restored(&archive, 3).expect("at the cap");
}

#[test]
fn verify_and_restore_accept_an_archive_that_expands_unevenly() {
	// The start alone expands far past the ratio; the whole does not.
	let zeros = vec![0u8; 96 << 20];
	let mut state = 0x9e37_79b9_7f4a_7c15_u64;
	let noise: Vec<u8> = (0..2 << 20)
		.map(|_| {
			state ^= state << 13;
			state ^= state >> 7;
			state ^= state << 17;
			state as u8
		})
		.collect();
	let archive = archive_of(&[("data/zeros", &zeros), ("data/noise", &noise)]);
	restored(&archive, MAX_MEMBERS).expect("restore accepts it");
	let exit = verified(&archive).0;
	assert_eq!(exit, ExitCode::SUCCESS);
}

#[test]
fn what_restore_refuses_in_a_counter_or_its_names_verify_refuses() {
	let uidnext = format!("data/mail/a/{}", StateFile::UidNext.name());
	let oversized = archive_of(&[(&uidnext, &[b'1'; 100])]);
	assert!(
		refusal(&oversized)
			.contains("the archive holds a UID counter or UIDVALIDITY that is too large")
	);
	let twice = archive_of(&[("data/mail/a/x", b"1"), ("data/mail/a/x", b"2")]);
	assert!(refusal(&twice).contains("archive names the same path twice"));
	let worded = archive_of(&[(&uidnext, b"not a number")]);
	assert!(refusal(&worded).contains("not a number"));
}

#[test]
fn names_that_add_up_past_the_bound_are_refused_by_both() {
	let archive = archive_of(&[("data/first", b"x"), ("data/second", b"x")]);
	let error = check_with_cap(&archive[..], None, MAX_EXPANDED, MAX_MEMBERS, 20)
		.err()
		.expect("verify");
	assert!(error.to_string().contains("more than 20 bytes"), "{error}");
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let staged = stage(&mut &archive[..], &data).expect("stage");
	let reader = staged.reader(None, MAX_EXPANDED).expect("reader");
	let error = inspect(reader, &data, false, MAX_MEMBERS, 20)
		.err()
		.expect("restore");
	assert!(error.to_string().contains("more than 20 bytes"), "{error}");
	check_with_cap(&archive[..], None, MAX_EXPANDED, MAX_MEMBERS, 21).expect("at the bound");
}

#[test]
fn of_two_dumps_the_first_is_judged() {
	let whole: &[u8] = b"--\n-- PostgreSQL database dump complete\n--\n\n";
	let cut: &[u8] = b"CREATE TABLE t ();\n";
	let good_first = archive_of(&[("database.sql", whole), ("database.sql", cut)]);
	assert_eq!(verified(&good_first).0, ExitCode::SUCCESS);
	restored(&good_first, MAX_MEMBERS).expect("restore reads it");
	let cut_first = archive_of(&[("database.sql", cut), ("database.sql", whole)]);
	assert!(refusal(&cut_first).contains("pg_dump closing marker"));
}

#[test]
fn a_member_a_restore_skips_is_not_refused() {
	let skipped = format!("other/{}", StateFile::JmapState.name());
	let archive = archive_of(&[(&skipped, b"x"), ("data/file", b"x")]);
	assert_eq!(verified(&archive).0, ExitCode::SUCCESS);
	restored(&archive, MAX_MEMBERS).expect("restore reads it");
}

/// A source that must not be read.
struct Unread;

impl Read for Unread {
	fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
		panic!("the archive was read past its header")
	}
}

#[test]
fn another_recipients_archive_is_refused_from_its_header() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let (other, other_recipient) = pair(dir.path(), "other");
	let sealed = seal(&archive_of(&[("data/mail", b"mail")]), &recipient);
	let other = Identity::load(&other).expect("identity");
	let hex = |path: &Path| -> String {
		let recipient = Recipient::load(path).expect("recipient");
		let fingerprint = recipient.fingerprint();
		fingerprint.iter().map(|b| format!("{b:02x}")).collect()
	};
	let expected = format!(
		"the archive is sealed for another identity (fingerprint {}, this one is {})",
		hex(&recipient),
		hex(&other_recipient)
	);
	let checked = check_with_cap(
		&sealed[..],
		Some(&other),
		MAX_EXPANDED,
		MAX_MEMBERS,
		MAX_NAME_BYTES,
	);
	let error = checked.err().expect("verified another's archive");
	assert_eq!(error.to_string(), expected);
	// The magic, the fingerprint and the wrapped key, and not a chunk.
	let header = MAGIC.len() + 8 + (32 + 1088 + 32 + 16);
	let source = (&sealed[..header]).chain(Unread);
	let error = open(source, Some(&other)).err().expect("opened");
	assert_eq!(error.to_string(), expected);
}

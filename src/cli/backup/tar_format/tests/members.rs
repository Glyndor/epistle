//! Reading and writing members: a size that changes while it is written, a
//! member whose data the caller never read, and the PAX global header.

use super::*;
use std::io::Read;

#[test]
fn a_member_whose_data_is_shorter_than_its_size_is_refused() {
	let mut writer = Writer::new(Vec::new(), None).expect("writer");
	let error = writer
		.member("data/a", 0o600, 5, &mut &b"abc"[..])
		.expect_err("a short read was archived as a whole member");
	assert!(error.to_string().contains("changed size"), "{error}");
}

#[test]
fn a_member_the_caller_did_not_read_is_skipped_with_its_padding() {
	let mut writer = Writer::new(Vec::new(), None).expect("writer");
	let first = vec![b'x'; 1000];
	writer
		.member("data/a", 0o600, 1000, &mut &first[..])
		.expect("a");
	writer
		.member("data/b", 0o600, 3, &mut &b"abc"[..])
		.expect("b");
	let tar = writer.finish().expect("finish");
	let mut reader = Reader::new(&tar[..], u64::MAX);
	let skipped = reader.next_member().expect("read").expect("a member");
	assert_eq!(skipped.name, "data/a");
	let next = reader.next_member().expect("read").expect("a member");
	assert_eq!((next.name.as_str(), next.size), ("data/b", 3));
	let mut data = Vec::new();
	reader.read_to_end(&mut data).expect("data");
	assert_eq!(data, b"abc");
	assert!(reader.next_member().expect("read").is_none());
}

/// A global header after the first block is accepted and its record ignored:
/// the limit the caller set is the one that applies. The record here is larger
/// than the archive, so honouring it would lift the caller's limit.
#[test]
fn a_recorded_size_after_the_first_block_is_ignored_and_the_limit_still_applies() {
	let mut tar = Vec::new();
	tar.extend_from_slice(&member_blocks("data/a", 0o600, 1000));
	tar.extend_from_slice(&[b'x'; 1000]);
	tar.resize(tar.len().div_ceil(512) * 512, 0);
	tar.extend_from_slice(&global_header(1 << 20));
	tar.extend_from_slice(&member_blocks("data/b", 0o600, 0));
	tar.extend_from_slice(&[0u8; 1024]);
	let mut bounded = Reader::new(&tar[..], 1024).bounded(1 << 40);
	assert!(
		read_all(&mut bounded).is_err(),
		"the caller's limit did not apply"
	);
	assert!(
		read_entries(&tar).is_ok(),
		"the record after the first block was refused"
	);
}

/// Read every member of `reader` to its end, data and trailer included.
fn read_all(reader: &mut Reader<&[u8]>) -> std::io::Result<()> {
	while reader.next_member()?.is_some() {
		std::io::copy(reader, &mut std::io::sink())?;
	}
	reader.drain()
}

#[test]
fn a_malformed_recorded_size_in_the_first_block_is_refused() {
	let record = pax_record(RECORDED_SIZE_KEY, "12x");
	let mut tar = header(b"pax_global_header", 0o644, record.len(), b'g').to_vec();
	tar.extend_from_slice(&record);
	tar.resize(tar.len().div_ceil(512) * 512, 0);
	tar.extend_from_slice(&[0u8; 1024]);
	let error = Reader::new(&tar[..], u64::MAX)
		.next_member()
		.expect_err("a malformed size was accepted");
	assert!(
		error
			.to_string()
			.contains("archive records a malformed size"),
		"{error}"
	);
}

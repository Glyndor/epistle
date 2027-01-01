//! The decompression ceiling of a restore: a gzip bomb is refused by name,
//! and an archive that expands to exactly the ceiling still restores. An
//! archive `backup` writes records the size of its tar, and a restore holds
//! it to that size rather than to how well its members compress.

use std::io::Write;

use super::gunzip::{
	FLOOR, MAX_EXPANDED, MAX_RATIO, expansion_limit, gunzip_archive, gunzip_capped,
};
use super::*;

fn gzip(data: &[u8]) -> Vec<u8> {
	let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
	encoder.write_all(data).expect("compress");
	encoder.finish().expect("finish")
}

#[test]
fn a_gzip_bomb_is_refused_for_its_expansion() {
	// One MiB of zeros compresses to about a kilobyte: a thousand times.
	let bomb = gzip(&vec![0u8; 1 << 20]);
	assert!(bomb.len() < 4096, "the bomb is small");
	let error = gunzip_capped(&bomb, 64 * 1024).expect_err("refused");
	assert!(
		error.to_string().contains("expands past 65536 bytes"),
		"refused for its size, not something else: {error}"
	);
}

#[test]
fn an_archive_that_reaches_the_ceiling_exactly_is_read() {
	let data = vec![7u8; 64 * 1024];
	let archive = gzip(&data);
	assert_eq!(gunzip_capped(&archive, 64 * 1024).expect("read"), data);
	let over = gzip(&vec![7u8; 64 * 1024 + 1]);
	assert!(gunzip_capped(&over, 64 * 1024).is_err());
}

#[test]
fn the_ceiling_is_a_ratio_of_the_archive_with_a_floor() {
	assert_eq!(expansion_limit(0, MAX_EXPANDED), FLOOR);
	assert_eq!(expansion_limit(1024, MAX_EXPANDED), FLOOR);
	let large = 64 << 20;
	assert_eq!(expansion_limit(large, MAX_EXPANDED), large * MAX_RATIO);
	assert_eq!(expansion_limit(u64::MAX, MAX_EXPANDED), MAX_EXPANDED);
	assert_eq!(MAX_EXPANDED, 1 << 40);
	// A bound under the floor is the ceiling: the floor never raises it.
	assert_eq!(expansion_limit(large, 1 << 20), 1 << 20);
}

#[test]
fn the_restore_reads_through_the_ceiling() {
	// Under the floor, what the archive holds comes back whole.
	let data = b"a backup".repeat(1000);
	assert_eq!(gunzip_archive(&gzip(&data)).expect("read"), data);
	// A damaged stream is an error, not a panic or an empty archive.
	assert!(gunzip_archive(b"\x1f\x8b not gzip").is_err());
}

#[test]
fn a_small_archive_cannot_expand_past_the_floor() {
	// About 64 KiB of archive that holds 65 MiB of zeros: past the floor, and
	// far past what a hundred times its size allows.
	let bomb = gzip(&vec![0u8; (FLOOR as usize) + (1 << 20)]);
	assert!(bomb.len() < (1 << 20), "the bomb is small: {}", bomb.len());
	let error = gunzip_archive(&bomb).expect_err("refused");
	assert!(error.to_string().contains("expands past"), "{error}");
	assert_eq!(FLOOR, 64 << 20);
}

fn config_for(data_dir: &std::path::Path) -> Config {
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
		data_dir
	))
	.expect("config")
}

#[test]
fn a_backup_of_a_message_that_compresses_a_thousand_times_restores() {
	let source = tempfile::tempdir().expect("tempdir");
	std::fs::write(source.path().join("zeros.bin"), vec![0u8; 70 << 20]).expect("write");
	let mut archive = Vec::new();
	let mut warnings = Vec::new();
	assert_eq!(
		run(&config_for(source.path()), &mut archive, &mut warnings),
		ExitCode::SUCCESS
	);
	let target = tempfile::tempdir().expect("tempdir");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&config_for(target.path()),
		&archive,
		true,
		false,
		&mut out,
		&mut status,
	);
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
	assert_eq!(
		std::fs::read(target.path().join("zeros.bin"))
			.expect("restored")
			.len(),
		70 << 20
	);
}

/// The tar of one member `name` of `size` zero bytes, which records `recorded`
/// as the size of its tar when it is `Some`.
fn tar_recording(name: &str, size: u64, recorded: Option<u64>) -> Vec<u8> {
	let mut tar = tar_format::Writer::new(Vec::new(), recorded).expect("writer");
	tar.member(
		name,
		0o600,
		size,
		&mut std::io::Read::take(std::io::repeat(0), size),
	)
	.expect("member");
	tar.finish().expect("end marker")
}

/// `tar` gzipped at `level`.
fn gzip_at(tar: &[u8], level: flate2::Compression) -> Vec<u8> {
	let mut encoder = flate2::write::GzEncoder::new(Vec::new(), level);
	encoder.write_all(tar).expect("compress");
	encoder.finish().expect("finish")
}

/// An archive of one member of `size` zero bytes that records `recorded` as
/// the size of its tar, gzipped.
fn archive_recording(size: u64, recorded: Option<u64>) -> Vec<u8> {
	gzip_at(
		&tar_recording("data/zeros.bin", size, recorded),
		flate2::Compression::default(),
	)
}

/// The same archive as [`archive_recording`] with the gzip stream stored
/// uncompressed: a damaged byte in a message body then decodes cleanly, and
/// only the checksum in the trailer can refuse it.
fn stored_archive(size: u64, recorded: Option<u64>) -> Vec<u8> {
	gzip_at(
		&tar_recording("data/zeros.bin", size, recorded),
		flate2::Compression::none(),
	)
}

/// Restore `archive` into an empty data directory. Returns the exit status and
/// the directory, so a test can see what was written under it.
fn restore_into_empty(archive: &[u8]) -> (ExitCode, tempfile::TempDir) {
	let target = tempfile::tempdir().expect("tempdir");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&config_for(target.path()),
		archive,
		true,
		false,
		&mut out,
		&mut status,
	);
	(exit, target)
}

/// Assert that `archive` is refused and that nothing was written under the
/// data directory it was restored into.
fn assert_refused_and_empty(archive: &[u8]) {
	let (exit, target) = restore_into_empty(archive);
	assert_eq!(exit, ExitCode::FAILURE, "the archive is refused");
	let written = std::fs::read_dir(target.path())
		.expect("read the data directory")
		.count();
	assert_eq!(written, 0, "nothing is written under the data directory");
}

fn restore_refused_or_not(archive: &[u8]) -> (ExitCode, Vec<u8>) {
	let target = tempfile::tempdir().expect("tempdir");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&config_for(target.path()),
		archive,
		true,
		false,
		&mut out,
		&mut status,
	);
	(exit, status)
}

#[test]
fn an_archive_that_holds_more_than_it_records_is_refused() {
	let archive = archive_recording(1000, Some(100));
	// The refusal is written to the process's standard error, which the test
	// does not capture, so the test holds the exit status to the refusal.
	let (exit, _) = restore_refused_or_not(&archive);
	assert_eq!(exit, ExitCode::FAILURE);
}

#[test]
fn an_archive_that_records_its_exact_size_restores() {
	let members = tar_format::member_len("data/zeros.bin", 1000);
	let archive = archive_recording(1000, Some(tar_format::recorded_size(members)));
	let (exit, status) = restore_refused_or_not(&archive);
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
}

/// A damaged archive is refused: one flipped bit in a message body changes what
/// the archive holds, and the checksum in the trailer no longer matches.
#[test]
fn a_flipped_bit_in_a_message_body_is_refused_before_anything_is_written() {
	let mut archive = stored_archive(1000, None);
	// The middle of the stream is inside the 1000 zero bytes of the member.
	let middle = archive.len() / 2;
	archive[middle] ^= 0x01;
	assert_refused_and_empty(&archive);
}

/// A flipped bit in the trailer's checksum is refused the same way.
#[test]
fn a_flipped_bit_in_the_trailer_is_refused() {
	let mut archive = stored_archive(1000, None);
	// The eight trailer bytes are the CRC32 and the length; the first is the CRC32.
	let crc = archive.len() - 8;
	archive[crc] ^= 0x01;
	assert_refused_and_empty(&archive);
}

/// An archive cut one byte before its end lacks part of the trailer, so it is
/// refused, and nothing is written.
#[test]
fn an_archive_cut_one_byte_before_its_end_is_refused() {
	let archive = stored_archive(1000, None);
	assert_refused_and_empty(&archive[..archive.len() - 1]);
}

/// A second gzip member after the archive is data that does not belong to it:
/// the archive is refused, and nothing is written.
#[test]
fn a_second_gzip_member_after_the_first_is_refused() {
	let mut archive = gzip_at(
		&tar_recording("data/first.bin", 100, None),
		flate2::Compression::default(),
	);
	archive.extend(gzip_at(
		&tar_recording("data/second.bin", 100, None),
		flate2::Compression::default(),
	));
	assert_refused_and_empty(&archive);
}

/// Restore `archive` with `--max-size` set to `max`, into an empty data directory.
fn restore_with_max(archive: &[u8], max: u64) -> (ExitCode, tempfile::TempDir) {
	let target = tempfile::tempdir().expect("tempdir");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore_from(
		&config_for(target.path()),
		&mut &archive[..],
		None,
		true,
		false,
		Some(max),
		&mut out,
		&mut status,
	);
	(exit, target)
}

/// A record past `--max-size` is refused before anything is written, and the
/// refusal names the option.
#[test]
fn a_record_past_max_size_is_refused_and_names_the_option() {
	let archive = archive_recording(1000, Some(4096));
	let (exit, target) = restore_with_max(&archive, 1024);
	assert_eq!(exit, ExitCode::FAILURE);
	let written = std::fs::read_dir(target.path())
		.expect("read the data directory")
		.count();
	assert_eq!(written, 0, "nothing is written under the data directory");
	let mut reader =
		tar_format::Reader::new(flate2::read::GzDecoder::new(&archive[..]), u64::MAX).bounded(1024);
	let error = reader.next_member().expect_err("the record is refused");
	assert!(error.to_string().contains("--max-size"), "{error}");
}

/// A record within `--max-size` restores.
#[test]
fn a_record_within_max_size_restores() {
	let archive = archive_recording(1000, Some(4096));
	let (exit, _) = restore_with_max(&archive, 8192);
	assert_eq!(exit, ExitCode::SUCCESS);
}

/// The size an option takes is a byte count or a count with K, M, G or T, and is
/// never zero.
#[test]
fn max_size_takes_bytes_or_a_binary_suffix() {
	assert_eq!(parse_size("1024"), Ok(1024));
	assert_eq!(parse_size("64K"), Ok(64 << 10));
	assert_eq!(parse_size("2m"), Ok(2 << 20));
	assert_eq!(parse_size("10G"), Ok(10 << 30));
	assert_eq!(parse_size("1T"), Ok(1 << 40));
	assert!(parse_size("0").is_err());
	assert!(parse_size("").is_err());
	assert!(parse_size("K").is_err());
	assert!(parse_size("10X").is_err());
}

/// The largest suffixed count fits; one more T overflows the 64-bit size and
/// is refused rather than wrapped.
#[test]
fn a_suffixed_size_past_64_bits_is_refused_and_the_largest_one_is_kept() {
	assert_eq!(parse_size("16777215T"), Ok(18_446_742_974_197_923_840));
	assert!(parse_size("16777216T").is_err());
	assert!(parse_size("18446744073709551615").is_ok());
	assert!(parse_size("18446744073709551616").is_err());
}

/// An archive that records a size past the bound is refused, even though it
/// records one, and nothing is written.
#[test]
fn an_archive_that_records_more_than_the_bound_is_refused() {
	let archive = archive_recording(1000, Some(u64::MAX));
	assert_refused_and_empty(&archive);
}

/// The bound is inclusive: an archive that records exactly the bound is not
/// refused for its record.
#[test]
fn an_archive_that_records_exactly_the_bound_is_not_refused_for_its_record() {
	let archive = archive_recording(1000, Some(MAX_EXPANDED));
	let (exit, _) = restore_into_empty(&archive);
	assert_eq!(exit, ExitCode::SUCCESS);
}

/// One byte past the bound is refused, and nothing is written.
#[test]
fn an_archive_that_records_one_byte_past_the_bound_is_refused() {
	let archive = archive_recording(1000, Some(MAX_EXPANDED + 1));
	assert_refused_and_empty(&archive);
}

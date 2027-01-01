use super::*;

/// The bytes before the first chunk.
const HEADER: usize =
	MAGIC.len() + super::super::keys::FINGERPRINT_LEN + super::super::keys::WRAPPED_LEN;

/// A full chunk as it is stored.
const STORED: usize = CHUNK + TAG_LEN;

fn pattern(len: usize) -> Vec<u8> {
	(0..len).map(|index| (index % 251) as u8).collect()
}

#[test]
fn every_length_around_a_chunk_reads_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 1] {
		let plain = pattern(len);
		let sealed = seal(&plain, &recipient);
		let chunks = len.div_ceil(CHUNK).max(1);
		assert_eq!(
			sealed.len(),
			HEADER + len + chunks * TAG_LEN,
			"length {len}"
		);
		assert!(
			unseal(&sealed, &identity).expect("open") == plain,
			"length {len}"
		);
	}
}

#[test]
fn a_chunk_changed_moved_repeated_or_cut_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let sealed = seal(&pattern(2 * CHUNK + 10), &recipient);
	let (header, body) = sealed.split_at(HEADER);
	let (first, rest) = body.split_at(STORED);
	let (second, last) = rest.split_at(STORED);
	let mut changed = sealed.clone();
	changed[HEADER + 5] ^= 1;
	let mut changed_header = sealed.clone();
	changed_header[MAGIC.len() + 40] ^= 1;
	let cases = [
		("a changed chunk", changed),
		("a changed header", changed_header),
		("moved chunks", [header, second, first, last].concat()),
		(
			"a repeated chunk",
			[header, first, first, second, last].concat(),
		),
		("a repeated last chunk", [header, body, last].concat()),
		("cut after a whole chunk", [header, first, second].concat()),
		("cut inside a chunk", sealed[..sealed.len() - 1].to_vec()),
		("cut after the header", header.to_vec()),
		("cut inside the header", header[..HEADER - 1].to_vec()),
	];
	for (what, damaged) in cases {
		assert!(unseal(&damaged, &identity).is_err(), "{what} was accepted");
	}
}

#[test]
fn another_identity_is_refused_with_both_fingerprints() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let (other, other_recipient) = pair(dir.path(), "other");
	let sealed = seal(b"mail", &recipient);
	let error = unseal(&sealed, &other).expect_err("another identity");
	let hex = |path: &Path| -> String {
		let recipient = Recipient::load(path).expect("recipient");
		let fingerprint = recipient.fingerprint();
		fingerprint.iter().map(|b| format!("{b:02x}")).collect()
	};
	assert_eq!(
		error.to_string(),
		format!(
			"the archive is sealed for another identity (fingerprint {}, this one is {})",
			hex(&recipient),
			hex(&other_recipient)
		)
	);
}

#[test]
fn keygen_prints_the_fingerprint_the_archives_carry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("key");
	let mut out = Vec::new();
	assert_eq!(keygen(&path, true, &mut out), ExitCode::SUCCESS);
	let report: serde_json::Value = serde_json::from_slice(&out).expect("json");
	let sealed = seal(b"mail", &dir.path().join("key.pub"));
	let carried: String = sealed[MAGIC.len()..][..super::super::keys::FINGERPRINT_LEN]
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	assert_eq!(report["fingerprint"], carried.as_str());
}

#[test]
fn an_encrypted_archive_without_an_identity_is_refused_by_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let sealed = seal(b"mail", &recipient);
	let error = open(&sealed[..], None).err().expect("refused");
	assert!(error.to_string().contains("--identity"), "{error}");
}

#[test]
fn a_plain_archive_passes_through_with_or_without_an_identity() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, _) = pair(dir.path(), "key");
	for plain in [&b""[..], b"abc", b"a stream longer than the magic"] {
		assert_eq!(unseal(plain, &identity).expect("open"), plain);
		let mut read = Vec::new();
		open(plain, None)
			.expect("open")
			.read_to_end(&mut read)
			.expect("read");
		assert_eq!(read, plain);
	}
}

#[test]
fn no_chunk_repeats_within_an_archive_or_between_two() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let plain = vec![0u8; 2 * CHUNK];
	let first = seal(&plain, &recipient);
	let second = seal(&plain, &recipient);
	let chunk = |sealed: &[u8], index: usize| {
		sealed[HEADER + index * STORED..HEADER + (index + 1) * STORED].to_vec()
	};
	assert!(chunk(&first, 0) != chunk(&first, 1), "one nonce twice");
	assert!(chunk(&first, 0) != chunk(&second, 0), "one key twice");
}

#[test]
fn a_newer_format_is_refused_by_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let mut sealed = seal(b"mail", &recipient);
	sealed[MAGIC.len() - 1] = b'2';
	let expected = "this archive was sealed by a newer epistle (format 2); restore it with that version or later";
	let error = unseal(&sealed, &identity).expect_err("newer format");
	assert_eq!(error.to_string(), expected);
	let error = open(&sealed[..], None).err().expect("refused");
	assert_eq!(error.to_string(), expected);
	let identity = Identity::load(&identity).expect("identity");
	let mut report = Vec::new();
	assert_eq!(
		crate::cli::backup::verify(&sealed[..], Some(&identity), false, &mut report),
		ExitCode::FAILURE
	);
}

#[test]
fn writing_and_reading_hold_about_one_chunk() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let recipient = Recipient::load(&recipient).expect("recipient");
	let mut sealed = Vec::new();
	let mut writer = SealWriter::new(&mut sealed, &recipient).expect("header");
	for _ in 0..5 {
		writer.write_all(&pattern(CHUNK)).expect("write");
	}
	drop(writer);
	assert_eq!(sealed.len(), HEADER + 4 * STORED, "chunks held back");

	let identity = Identity::load(&identity).expect("identity");
	let mut source = io::Cursor::new(&sealed[..]);
	let mut byte = [0u8];
	open(&mut source, Some(&identity))
		.expect("open")
		.read_exact(&mut byte)
		.expect("first chunk");
	assert_eq!(source.position(), (HEADER + STORED + 1) as u64);
}

use super::*;

const NOW: u64 = 1_893_456_000; // 2030-01-01 UTC.

fn certificate_at(dir: &Path, expiry_day: u8, modified: u64) {
	let (cert, key) = issued_certificate(2030, 1, expiry_day);
	fs::create_dir_all(dir.join("acme")).expect("ACME directory");
	let path = cert_path(dir);
	fs::write(&path, cert.pem()).expect("certificate file");
	fs::write(key_path(dir), key.serialize_pem()).expect("key file");
	fs::File::options()
		.write(true)
		.open(path)
		.expect("open certificate")
		.set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(modified)))
		.expect("certificate mtime");
}

#[test]
fn fresh_mtime_with_five_days_until_not_after_is_due() {
	let dir = tempfile::tempdir().expect("directory");
	certificate_at(dir.path(), 6, NOW);
	assert!(
		needs_renewal(dir.path(), 30, NOW),
		"certificate expiring in five days must renew despite fresh mtime"
	);
}

#[test]
fn not_after_controls_the_exact_renewal_boundary() {
	let dir = tempfile::tempdir().expect("directory");
	certificate_at(dir.path(), 31, NOW);
	assert!(
		!needs_renewal(dir.path(), 30, NOW - 1),
		"certificate must remain current until its renewal window opens"
	);
	assert!(
		needs_renewal(dir.path(), 30, NOW),
		"certificate must renew at the exact notAfter renewal boundary"
	);
}

#[test]
fn old_mtime_does_not_renew_a_certificate_outside_its_window() {
	let dir = tempfile::tempdir().expect("directory");
	certificate_at(dir.path(), 31, NOW - 100 * 86_400);
	assert!(
		!needs_renewal(dir.path(), 5, NOW),
		"certificate outside its renewal window must ignore old mtime"
	);
}

/// The kept pair is presented only while its certificate has not expired: one
/// that expired before now is not, one that runs on is.
#[test]
fn a_kept_pair_is_presented_only_until_its_expiry() {
	let dir = tempfile::tempdir().expect("directory");
	fs::create_dir_all(previous_dir(dir.path())).expect("kept pair directory");
	let kept = |year: i32| {
		let (cert, key) = issued_certificate(year, 1, 1);
		fs::write(previous_cert_path(dir.path()), cert.pem()).expect("kept certificate");
		fs::write(previous_key_path(dir.path()), key.serialize_pem()).expect("kept key");
		previous_pair_is_issued(dir.path())
	};
	assert!(!kept(2001), "a certificate that expired is not presented");
	assert!(kept(2099), "a certificate that runs on is presented");
}

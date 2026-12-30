use super::*;

#[test]
fn a_body_is_hashed_once_per_canonical_form() {
	let body = b"a  b \r\n\r\n\r\n";
	let mut hashes = BodyHashes::new(body);
	for _ in 0..10 {
		hashes.of(Canon::Relaxed);
		hashes.of(Canon::Simple);
	}
	assert_eq!(hashes.computed, 2);

	for form in [Canon::Simple, Canon::Relaxed] {
		let canonical = canon::body(form, body);
		let hash = hashes.of(form);
		assert_eq!(hash.length, canonical.len());
		assert_eq!(
			hash.digest.as_ref(),
			ring::digest::digest(&SHA256, &canonical).as_ref()
		);
	}
}

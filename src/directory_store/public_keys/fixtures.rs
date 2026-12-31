//! Keys built for the tests: an OpenPGP certificate of the packets the reader
//! looks at, and an S/MIME certificate. Neither signs anything.

use rcgen::{CertificateParams, KeyPair, SanType};

/// One new-format packet of `tag`.
pub(crate) fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
	let mut packet = vec![0xc0 | tag, 0xff];
	packet.extend(u32::try_from(body.len()).expect("length").to_be_bytes());
	packet.extend(body);
	packet
}

/// A version 4 public key packet body whose key material is `seed`.
pub(crate) fn key_body(seed: u8) -> Vec<u8> {
	let mut body = vec![4, 0, 0, 0, 1, 22];
	body.extend([seed; 32]);
	body
}

/// A certificate with one user identifier for each of `user_ids`.
pub(crate) fn openpgp(seed: u8, user_ids: &[&str]) -> Vec<u8> {
	let mut certificate = packet(6, &key_body(seed));
	for user_id in user_ids {
		certificate.extend(packet(13, user_id.as_bytes()));
	}
	certificate
}

/// A self-signed certificate for `address`, DER and PEM.
pub(crate) fn smime(address: &str) -> (Vec<u8>, String) {
	let key = KeyPair::generate().expect("key");
	let mut params = CertificateParams::default();
	params.subject_alt_names = vec![SanType::Rfc822Name(address.try_into().expect("ia5"))];
	let certificate = params.self_signed(&key).expect("certificate");
	(certificate.der().as_ref().to_vec(), certificate.pem())
}

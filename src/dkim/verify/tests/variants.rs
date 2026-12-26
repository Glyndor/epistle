//! Signatures written in the forms RFC 6376 allows around the `b=` tag, the
//! key of a TLS-RPT report (`s=tlsrpt`, RFC 8460 section 3), and a `d=` that
//! is not a host name.

use super::*;
use std::collections::HashMap;

use crate::dkim::signature::{Algorithm, Canon};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::base::KeyDns;

const FROM: &str = " Alice <alice@example.org>";
const SUBJECT: &str = " Greetings";
const BODY: &[u8] = b"Hello world\r\n";

/// A message signed with a fresh ed25519 key over its `From` and `Subject`
/// fields, with `c=` set to `canon`. The `b` tag is written as `b` then
/// `gap` then `=`, so `gap` is the white space an author may place there.
/// `record_services` is the `s=` tag of the key record, empty for none.
fn signed(canon: Canon, gap: &str, record_services: &str) -> (Vec<u8>, KeyDns) {
	let rng = SystemRandom::new();
	let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate key");
	let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("load key");
	let mode = match canon {
		Canon::Simple => "simple",
		Canon::Relaxed => "relaxed",
	};

	let body_hash = BASE64.encode(ring::digest::digest(
		&ring::digest::SHA256,
		&canon::body(canon, BODY),
	));
	let dkim_value = format!(
		" v=1; a=ed25519-sha256; c={mode}/{mode}; d=example.org; s=sel; h=from:subject; bh={body_hash}; b{gap}="
	);

	let mut hash_input = String::new();
	hash_input.push_str(&canon::header(canon, "From", FROM));
	hash_input.push_str(&canon::header(canon, "Subject", SUBJECT));
	let mut dkim_line = canon::header(canon, "DKIM-Signature", &dkim_value);
	dkim_line.truncate(dkim_line.len() - 2);
	hash_input.push_str(&dkim_line);

	// An Ed25519-SHA256 signature covers the SHA-256 digest of the header
	// data (RFC 8463 section 3).
	let signed = Algorithm::Ed25519Sha256.signed_bytes(hash_input.as_bytes());
	let signature = BASE64.encode(key_pair.sign(signed.as_ref()).as_ref());
	let message = format!(
		"From:{FROM}\r\nSubject:{SUBJECT}\r\nDKIM-Signature:{dkim_value}{signature}\r\n\r\nHello world\r\n"
	);

	let public_key = BASE64.encode(key_pair.public_key().as_ref());
	let mut records = HashMap::new();
	records.insert(
		"sel._domainkey.example.org".to_string(),
		vec![format!(
			"v=DKIM1; k=ed25519; {record_services}p={public_key}"
		)],
	);
	(
		message.into_bytes(),
		KeyDns {
			records,
			fail: false,
		},
	)
}

#[tokio::test]
async fn a_b_tag_with_white_space_before_its_equals_sign_verifies() {
	for canon in [Canon::Simple, Canon::Relaxed] {
		for gap in ["", "\r\n\t", " \r\n\t ", "\t", " \t "] {
			let (message, dns) = signed(canon, gap, "");
			let results = verify_message(&dns, &message).await;
			assert_eq!(
				results[0].outcome,
				DkimOutcome::Pass,
				"{canon:?}, gap {gap:?}: {results:?}"
			);
		}
	}
}

#[tokio::test]
async fn a_tls_rpt_report_verifies_with_a_key_published_for_tlsrpt() {
	let (message, dns) = signed(Canon::Relaxed, "", "s=tlsrpt; ");
	assert!(
		verify_tlsrpt(&dns, &message).await,
		"a report signed with an s=tlsrpt key verifies"
	);
	// Ordinary mail is still read against the keys that cover email.
	let results = verify_message(&dns, &message).await;
	assert_eq!(results[0].outcome, DkimOutcome::PermError, "{results:?}");
}

#[tokio::test]
async fn a_key_for_another_service_does_not_verify_a_tls_rpt_report() {
	let (message, dns) = signed(Canon::Relaxed, "", "s=other; ");
	assert!(!verify_tlsrpt(&dns, &message).await);
}

#[tokio::test]
async fn a_signature_whose_domain_is_not_a_host_name_names_no_domain() {
	let dns = KeyDns {
		records: HashMap::new(),
		fail: false,
	};
	let raw = b"From: a@example.org\r\nDKIM-Signature: v=1; a=rsa-sha256; d=x.example(; s=sel; h=from; bh=AAAA; b=AAAA\r\n\r\nbody\r\n";
	let results = verify_message(&dns, raw).await;
	assert_eq!(results.len(), 1);
	assert_eq!(results[0].outcome, DkimOutcome::PermError);
	assert_eq!(results[0].domain, None, "{results:?}");
}

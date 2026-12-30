//! `signature_expiry_secs`: the `t=` and `x=` tags, their values, that the
//! project's own verifier honours them, and that they are covered by `b=`.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::base::{OneKeyDns, temp_signer};
use super::*;
use crate::dkim::DkimOutcome;

const RAW: &[u8] =
	b"From: alice@example.org\r\nSubject: hi\r\nTo: bob@elsewhere.example\r\n\r\nHello\r\n";

fn now_secs() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_secs()
}

/// The `(name, value)` tags of every `DKIM-Signature` field in `text`.
fn signature_tags(text: &str) -> Vec<Vec<(String, String)>> {
	text.split("DKIM-Signature:")
		.skip(1)
		.map(|field| {
			let unfolded = field.replace("\r\n", "").replace('\t', "");
			unfolded
				.split(';')
				.filter_map(|tag| tag.split_once('='))
				.map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
				.collect()
		})
		.collect()
}

fn tag(tags: &[(String, String)], name: &str) -> Option<u64> {
	tags.iter()
		.find(|(key, _)| key == name)
		.map(|(_, value)| value.parse().expect("numeric tag"))
}

fn dns_for(signer: &Signer, record: String) -> OneKeyDns {
	let mut records = HashMap::new();
	records.insert(
		format!("{}._domainkey.example.org", signer.selector()),
		vec![record],
	);
	OneKeyDns { records }
}

async fn outcome(dns: &OneKeyDns, signature: &str) -> DkimOutcome {
	let mut signed = signature.as_bytes().to_vec();
	signed.extend_from_slice(RAW);
	let results = crate::dkim::verify_message(dns, &signed).await;
	assert_eq!(results.len(), 1, "{results:?}");
	results[0].outcome
}

#[test]
fn without_the_setting_the_signature_has_no_t_or_x() {
	let (signer, _) = temp_signer();
	let signature = signer.sign("example.org", RAW).expect("signs");
	let tags = signature_tags(&signature);
	assert_eq!(tags.len(), 1);
	assert_eq!(tag(&tags[0], "t"), None);
	assert_eq!(tag(&tags[0], "x"), None);
}

#[test]
fn with_the_setting_x_is_t_plus_the_setting() {
	let (signer, _) = temp_signer();
	let signer = signer.with_expiry(Some(86_400));
	let before = now_secs();
	let signature = signer.sign("example.org", RAW).expect("signs");
	let after = now_secs();
	let tags = signature_tags(&signature);
	let signed_at = tag(&tags[0], "t").expect("t= is written");
	let expires_at = tag(&tags[0], "x").expect("x= is written");
	assert!((before..=after).contains(&signed_at), "t={signed_at}");
	assert_eq!(expires_at, signed_at + 86_400);
}

#[tokio::test]
async fn a_signature_with_a_future_x_verifies() {
	let (signer, record) = temp_signer();
	let signer = signer.with_expiry(Some(3_600));
	let signature = signer.sign("example.org", RAW).expect("signs");
	let dns = OneKeyDns {
		records: HashMap::from([("sel._domainkey.example.org".to_string(), vec![record])]),
	};
	assert_eq!(outcome(&dns, &signature).await, DkimOutcome::Pass);
}

#[tokio::test]
async fn a_signature_is_refused_after_its_x() {
	// A one-second window: the verifier accepts while the clock reads t or
	// t+1 and refuses from t+2, so the sleep crosses the expiry for certain.
	let (signer, record) = temp_signer();
	let signer = signer.with_expiry(Some(1));
	let signature = signer.sign("example.org", RAW).expect("signs");
	let dns = dns_for(&signer, record);
	let tags = signature_tags(&signature);
	let expires_at = tag(&tags[0], "x").expect("x=");
	assert!(now_secs() <= expires_at, "the window is still open");
	tokio::time::sleep(Duration::from_millis(2_100)).await;
	assert_eq!(outcome(&dns, &signature).await, DkimOutcome::Fail);
}

#[tokio::test]
async fn x_is_covered_by_the_signature() {
	let (signer, record) = temp_signer();
	let signer = signer.with_expiry(Some(3_600));
	let signature = signer.sign("example.org", RAW).expect("signs");
	let dns = OneKeyDns {
		records: HashMap::from([("sel._domainkey.example.org".to_string(), vec![record])]),
	};
	let at = signature.find("x=").expect("x=") + 2;
	let end = at + signature[at..].find(';').expect("end of x=");
	let forged = format!("{}9999999999{}", &signature[..at], &signature[end..]);
	assert_ne!(forged, signature);
	assert_eq!(outcome(&dns, &forged).await, DkimOutcome::Fail);
}

#[test]
fn dual_signing_writes_the_same_t_and_x_in_both_signatures() {
	let (signer, _) = temp_signer();
	let key = concat!(env!("CARGO_MANIFEST_DIR"), "/src/dkim/test_rsa_key.pem");
	let signer = signer
		.with_expiry(Some(7_200))
		.with_rsa("rsa1", std::path::Path::new(key))
		.expect("RSA key loads");
	let signature = signer.sign("example.org", RAW).expect("signs");
	let fields = signature_tags(&signature);
	assert_eq!(fields.len(), 2);
	let t: Vec<_> = fields
		.iter()
		.map(|tags| tag(tags, "t").expect("t="))
		.collect();
	let x: Vec<_> = fields
		.iter()
		.map(|tags| tag(tags, "x").expect("x="))
		.collect();
	assert_eq!(t[0], t[1]);
	assert_eq!(x, vec![t[0] + 7_200, t[1] + 7_200]);
}

#[test]
fn maximum_expiry_saturates_without_panicking() {
	let (signer, _) = temp_signer();
	let signer = signer.with_expiry(Some(u64::MAX));
	let signature = signer.sign("example.org", RAW).expect("signs");
	let fields = signature_tags(&signature);
	let signed_at = tag(&fields[0], "t").expect("t=");
	assert_eq!(
		tag(&fields[0], "x"),
		Some(signed_at.saturating_add(u64::MAX))
	);
}

#[test]
fn a_rotated_key_keeps_the_setting() {
	let (pem, _) = generate_key().expect("generate");
	let mut file = tempfile::NamedTempFile::new().expect("temp file");
	std::io::Write::write_all(&mut file, pem.as_bytes()).expect("write key");
	let (signer, _) = temp_signer();
	let signer = signer.with_expiry(Some(86_400));
	let rotated = signer
		.with_rotated_keys("sel2", file.path(), None)
		.expect("rotated signer");
	let signature = rotated.sign("example.org", RAW).expect("signs");
	let tags = signature_tags(&signature);
	assert_eq!(
		tag(&tags[0], "x").expect("x=") - tag(&tags[0], "t").expect("t="),
		86_400
	);
}

#[test]
fn a_rotated_dual_signer_keeps_its_rsa_selector_and_expiry() {
	let (pem, _) = generate_key().expect("generate");
	let mut ed_file = tempfile::NamedTempFile::new().expect("ed temp file");
	std::io::Write::write_all(&mut ed_file, pem.as_bytes()).expect("write ed key");
	let rsa_path = std::path::Path::new(concat!(
		env!("CARGO_MANIFEST_DIR"),
		"/src/dkim/test_rsa_key.pem"
	));
	let (signer, _) = temp_signer();
	let signer = signer
		.with_expiry(Some(3_600))
		.with_rsa("rsa1", rsa_path)
		.expect("RSA key loads");
	let rotated = signer
		.with_rotated_keys("sel2", ed_file.path(), None)
		.expect("rotated signer");
	assert_eq!(rotated.rsa_selector(), Some("rsa1"));
	let fields = signature_tags(&rotated.sign("example.org", RAW).expect("signs"));
	assert_eq!(fields.len(), 2);
	for tags in fields {
		let signed_at = tag(&tags, "t").expect("t=");
		assert_eq!(tag(&tags, "x"), Some(signed_at + 3_600));
	}
}

#[tokio::test]
async fn a_changed_t_fails() {
	let (signer, record) = temp_signer();
	let signer = signer.with_expiry(Some(3_600));
	let signature = signer.sign("example.org", RAW).expect("signs");
	let dns = dns_for(&signer, record);
	let signed_at = tag(&signature_tags(&signature)[0], "t").expect("t=");
	let forged = signature.replacen(
		&format!("t={signed_at};"),
		&format!("t={};", signed_at - 1),
		1,
	);
	assert_ne!(forged, signature);
	assert_eq!(outcome(&dns, &forged).await, DkimOutcome::Fail);
}

#[test]
fn with_expiry_none_removes_t_and_x() {
	let (signer, _) = temp_signer();
	let signer = signer.with_expiry(Some(3_600)).with_expiry(None);
	let signature = signer.sign("example.org", RAW).expect("signs");
	let tags = signature_tags(&signature);
	assert_eq!(tags.len(), 1);
	assert_eq!(tag(&tags[0], "t"), None);
	assert_eq!(tag(&tags[0], "x"), None);
}

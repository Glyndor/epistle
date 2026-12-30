//! The checks an issued chain passes before it is installed: the names it
//! covers, its validity at the moment it is judged, the text it holds, and how
//! its certificates link to one another. A chain the checks refuse writes
//! nothing when it is installed.

use super::issued::check_issued;
use super::*;

/// The moment the chains are judged at, in epoch seconds (January 2027).
const NOW: u64 = 1_800_000_000;

fn domains(names: &[&str]) -> Vec<String> {
	names.iter().map(|name| name.to_string()).collect()
}

/// An authority named `common_name` that signs the test leaves. It keeps the
/// key it signs with, so the certificate it publishes is the one that issued
/// a leaf; another authority with the same name is a different one.
fn authority(common_name: &str) -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
	let mut params =
		rcgen::CertificateParams::new(Vec::<String>::new()).expect("authority parameters");
	params.distinguished_name.push(
		rcgen::DnType::CommonName,
		rcgen::DnValue::Utf8String(common_name.to_string()),
	);
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("authority key");
	rcgen::CertifiedIssuer::self_signed(params, key).expect("authority")
}

/// A leaf for `names`, valid from `from` until `until` (year, month, day),
/// signed by `issuer`, as the PEM of the certificate and the PEM of its key.
fn leaf_signed_by(
	names: &[&str],
	from: (i32, u8, u8),
	until: (i32, u8, u8),
	issuer: &rcgen::Issuer<'_, rcgen::KeyPair>,
) -> (String, String) {
	let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
	let mut params = rcgen::CertificateParams::new(names).expect("certificate parameters");
	params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
	params.not_after = rcgen::date_time_ymd(until.0, until.1, until.2);
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
	let certificate = params.signed_by(&key, issuer).expect("certificate");
	(certificate.pem(), key.serialize_pem())
}

/// A leaf for `names` signed by the test issuer, as PEM.
fn leaf_pem(names: &[&str], from: (i32, u8, u8), until: (i32, u8, u8)) -> String {
	leaf_signed_by(names, from, until, &test_issuer()).0
}

#[test]
fn a_chain_that_covers_its_names_and_is_valid_now_is_accepted() {
	let pem = leaf_pem(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1));

	check_issued(&pem, &domains(&["mail.example.org"]), NOW).expect("accepted");
}

#[test]
fn a_chain_for_another_name_is_refused() {
	let pem = leaf_pem(&["other.example.org"], (2020, 1, 1), (2030, 1, 1));

	let error = check_issued(&pem, &domains(&["mail.example.org"]), NOW)
		.expect_err("a certificate for another name must be refused");
	assert!(
		error
			.to_string()
			.contains("does not cover mail.example.org"),
		"{error}"
	);
}

#[test]
fn an_expired_chain_is_refused() {
	let pem = leaf_pem(&["mail.example.org"], (2020, 1, 1), (2026, 6, 1));

	let error = check_issued(&pem, &domains(&["mail.example.org"]), NOW)
		.expect_err("an expired certificate must be refused");
	assert!(error.to_string().contains("expired"), "{error}");
}

#[test]
fn a_chain_not_valid_yet_is_refused() {
	let pem = leaf_pem(&["mail.example.org"], (2028, 1, 1), (2030, 1, 1));

	let error = check_issued(&pem, &domains(&["mail.example.org"]), NOW)
		.expect_err("a certificate not valid yet must be refused");
	assert!(error.to_string().contains("not valid yet"), "{error}");
}

#[test]
fn an_empty_chain_is_refused() {
	let error = check_issued("", &domains(&["mail.example.org"]), NOW)
		.expect_err("an empty chain must be refused");
	assert!(error.to_string().contains("empty"), "{error}");
}

#[test]
fn text_after_the_chain_is_refused() {
	let pem = leaf_pem(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1));
	let chain = format!("{pem}garbage after the chain\n");

	let error = check_issued(&chain, &domains(&["mail.example.org"]), NOW)
		.expect_err("text after the chain must be refused");
	assert!(error.to_string().contains("not a certificate"), "{error}");
}

#[test]
fn a_certificate_not_issued_by_the_one_after_it_is_refused() {
	let leaf = leaf_pem(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1));
	let chain = format!("{leaf}{}", authority("Unrelated CA").pem());

	let error = check_issued(&chain, &domains(&["mail.example.org"]), NOW)
		.expect_err("a chain whose links do not match must be refused");
	assert!(
		error.to_string().contains("not issued by the one after it"),
		"{error}"
	);
}

#[test]
fn a_chain_with_the_authority_that_issued_the_leaf_is_accepted() {
	let issuer = authority("Epistle Test CA");
	let (leaf, _) = leaf_signed_by(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1), &issuer);
	let chain = format!("{leaf}{}", issuer.pem());

	check_issued(&chain, &domains(&["mail.example.org"]), NOW).expect("accepted");
}

#[test]
fn an_authority_with_the_same_name_under_another_key_is_refused() {
	let issuer = authority("Epistle Test CA");
	let (leaf, _) = leaf_signed_by(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1), &issuer);
	// The name is the one the leaf names as its issuer, and the key is not:
	// the leaf was not signed by this certificate.
	let impostor = authority("Epistle Test CA");
	let chain = format!("{leaf}{}", impostor.pem());

	let error = check_issued(&chain, &domains(&["mail.example.org"]), NOW)
		.expect_err("a same-name certificate under another key must be refused");
	assert!(
		error.to_string().contains("not issued by the one after it"),
		"{error}"
	);
}

#[test]
fn a_chain_the_gate_refuses_writes_nothing() {
	let dir = tempfile::tempdir().expect("directory");
	let issuer = authority("Epistle Test CA");
	let (leaf, key) = leaf_signed_by(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1), &issuer);
	// The key is the leaf's own, so the TLS acceptor would take the pair: only
	// the link check refuses it.
	let impostor = authority("Epistle Test CA");
	let chain = format!("{leaf}{}", impostor.pem());

	let refused = install_issued(
		dir.path(),
		&chain,
		&key,
		&domains(&["mail.example.org"]),
		None,
		NOW,
	);

	assert!(
		matches!(&refused, Err(AcmeError::Protocol(_))),
		"{refused:?}"
	);
	assert!(!cert_path(dir.path()).exists(), "no certificate is written");
	assert!(!key_path(dir.path()).exists(), "no key is written");
}

#[test]
fn a_chain_the_order_asked_for_is_installed() {
	let dir = tempfile::tempdir().expect("directory");
	let issuer = authority("Epistle Test CA");
	let (leaf, key) = leaf_signed_by(&["mail.example.org"], (2020, 1, 1), (2030, 1, 1), &issuer);
	let chain = format!("{leaf}{}", issuer.pem());

	install_issued(
		dir.path(),
		&chain,
		&key,
		&domains(&["mail.example.org"]),
		None,
		NOW,
	)
	.expect("installed");

	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("certificate"),
		chain
	);
}

#[test]
fn a_chain_for_another_name_leaves_the_installed_pair_as_it_was() {
	let dir = tempfile::tempdir().expect("directory");
	let issuer = authority("Epistle Test CA");
	let asked = domains(&["mail.example.org"]);
	let chain_for = |name: &str| {
		let (leaf, key) = leaf_signed_by(&[name], (2020, 1, 1), (2030, 1, 1), &issuer);
		(format!("{leaf}{}", issuer.pem()), key)
	};
	let on_disk = || {
		[cert_path(dir.path()), key_path(dir.path())]
			.map(|path| fs::read(path).expect("installed file"))
	};
	let (chain, key) = chain_for("mail.example.org");
	install_issued(dir.path(), &chain, &key, &asked, None, NOW).expect("installed");
	let installed = on_disk();

	let (other, other_key) = chain_for("other.example.org");
	let refused = install_issued(dir.path(), &other, &other_key, &asked, None, NOW);

	assert!(
		matches!(&refused, Err(AcmeError::Protocol(_))),
		"{refused:?}"
	);
	assert_eq!(on_disk(), installed);
}

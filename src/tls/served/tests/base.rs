use super::*;

fn config(dir: &std::path::Path, acme: bool) -> Config {
	let mut config: Config =
		toml::from_str("hostname = 'mail.example.org'\ndata_dir = '.'").expect("config");
	config.data_dir = dir.to_path_buf();
	config.tls = Some(Tls {
		cert_file: dir.join("bootstrap.pem"),
		key_file: dir.join("bootstrap.key"),
		client_ca: Some(dir.join("ca.pem")),
	});
	if acme {
		config.acme = Some(
			toml::from_str(
				"directory_url = 'https://acme.invalid/directory'\ndomains = ['mail.example.org']",
			)
			.expect("acme"),
		);
	}
	config
}

fn write_acme_pair(dir: &std::path::Path) {
	let pair = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	std::fs::create_dir_all(dir.join("acme")).expect("acme dir");
	std::fs::write(dir.join("acme/cert.pem"), pair.cert.pem()).expect("cert");
	std::fs::write(dir.join("acme/key.pem"), pair.signing_key.serialize_pem()).expect("key");
}

#[test]
fn without_acme_the_static_pair_wins_even_if_an_acme_pair_exists() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), false)).expect("served");
	assert_eq!(served.source, CertSource::Static);
	assert_eq!(served.tls.cert_file, dir.path().join("bootstrap.pem"));
}

#[test]
fn acme_pair_wins_and_keeps_the_client_ca() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Acme);
	assert_eq!(served.tls.cert_file, dir.path().join("acme/cert.pem"));
	assert_eq!(served.tls.key_file, dir.path().join("acme/key.pem"));
	assert_eq!(served.tls.client_ca, Some(dir.path().join("ca.pem")));
}

#[test]
fn missing_or_broken_acme_pair_falls_back_to_static() {
	let dir = tempfile::tempdir().expect("dir");
	let absent = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(absent.source, CertSource::Static);
	write_acme_pair(dir.path());
	std::fs::write(dir.path().join("acme/key.pem"), "garbage").expect("break key");
	let broken = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(broken.source, CertSource::Static);
}

/// The PEM of a certificate an authority issued (signed by another
/// certificate) for `mail.example.org`, valid until January 1 of `year`,
/// and of its key.
fn issued_pem(year: i32) -> (String, String) {
	let issuer_key =
		rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("issuer key");
	let mut issuer_params = rcgen::CertificateParams::new(Vec::new()).expect("issuer parameters");
	issuer_params.distinguished_name.push(
		rcgen::DnType::CommonName,
		rcgen::DnValue::Utf8String("Epistle Test CA".to_string()),
	);
	let issuer = rcgen::Issuer::new(issuer_params, issuer_key);
	let mut params = rcgen::CertificateParams::new(vec!["mail.example.org".into()])
		.expect("certificate parameters");
	params.not_after = rcgen::date_time_ymd(year, 1, 1);
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
	let cert = params.signed_by(&key, &issuer).expect("certificate");
	(cert.pem(), key.serialize_pem())
}

/// Keep `cert` and `key` as the previous ACME pair, where the renewal keeps it.
fn write_previous_pair(dir: &std::path::Path, cert: &str, key: &str) {
	std::fs::create_dir_all(dir.join("acme/prev")).expect("previous directory");
	std::fs::write(dir.join("acme/prev/cert.pem"), cert).expect("previous cert");
	std::fs::write(dir.join("acme/prev/key.pem"), key).expect("previous key");
}

/// Write the `[tls]` pair the configuration names, a self-signed one.
fn write_static_pair(dir: &std::path::Path) {
	let pair = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	std::fs::write(dir.join("bootstrap.pem"), pair.cert.pem()).expect("static cert");
	std::fs::write(dir.join("bootstrap.key"), pair.signing_key.serialize_pem())
		.expect("static key");
}

/// Replace the certificate in place with another one, so that the pair in
/// place does not load.
fn break_acme_pair(dir: &std::path::Path) {
	let other = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("other");
	std::fs::write(dir.join("acme/cert.pem"), other.cert.pem()).expect("cert");
}

/// A renewal that stopped between the two files leaves the pair in place
/// unusable: the server presents the issued pair the renewal kept beside it.
#[test]
fn an_unusable_acme_pair_falls_back_to_the_previous_acme_pair() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	let (cert, key) = issued_pem(2031);
	write_previous_pair(dir.path(), &cert, &key);
	break_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Acme);
	assert_eq!(served.tls.cert_file, dir.path().join("acme/prev/cert.pem"));
	assert_eq!(served.tls.key_file, dir.path().join("acme/prev/key.pem"));
}

/// The pair in place wins over the one kept before it while it is usable.
#[test]
fn the_acme_pair_in_place_wins_over_the_previous_one() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	let (cert, key) = issued_pem(2031);
	write_previous_pair(dir.path(), &cert, &key);
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Acme);
	assert_eq!(served.tls.cert_file, dir.path().join("acme/cert.pem"));
}

/// A placeholder nobody issued is not presented in place of the `[tls]`
/// pair, even though it loads.
#[test]
fn a_self_issued_previous_pair_is_not_presented_over_the_static_pair() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	write_static_pair(dir.path());
	let placeholder =
		rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("placeholder");
	write_previous_pair(
		dir.path(),
		&placeholder.cert.pem(),
		&placeholder.signing_key.serialize_pem(),
	);
	break_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Static);
	assert_eq!(served.tls.cert_file, dir.path().join("bootstrap.pem"));
}

/// An issued pair whose validity has ended is not presented in place of the
/// `[tls]` pair.
#[test]
fn an_expired_previous_pair_is_not_presented_over_the_static_pair() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	write_static_pair(dir.path());
	let (cert, key) = issued_pem(2020);
	write_previous_pair(dir.path(), &cert, &key);
	break_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Static);
	assert_eq!(served.tls.cert_file, dir.path().join("bootstrap.pem"));
}

#[test]
fn mismatched_acme_key_falls_back_to_static() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	let other = rcgen::generate_simple_self_signed(vec!["x.example.org".into()]).expect("other");
	std::fs::write(
		dir.path().join("acme/key.pem"),
		other.signing_key.serialize_pem(),
	)
	.expect("key");
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Static);
}

#[test]
fn no_sections_and_no_pair_resolves_to_none() {
	let dir = tempfile::tempdir().expect("dir");
	let mut config = config(dir.path(), false);
	config.tls = None;
	assert!(served_tls(&config).is_none());
}

/// With `[acme]` on and no certificate at the ACME path, the server
/// presents the bootstrap pair `init` writes under `keys/`. It comes
/// up that way and asks the authority for a certificate instead of
/// exiting for want of one.
#[test]
fn acme_without_a_pair_serves_the_bootstrap_pair() {
	let dir = tempfile::tempdir().expect("dir");
	std::fs::create_dir_all(dir.path().join("keys")).expect("keys dir");
	let pair = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	std::fs::write(dir.path().join("keys/cert.pem"), pair.cert.pem()).expect("cert");
	std::fs::write(
		dir.path().join("keys/key.pem"),
		pair.signing_key.serialize_pem(),
	)
	.expect("key");
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Static);
	assert_eq!(served.tls.cert_file, dir.path().join("keys/cert.pem"));
	assert_eq!(served.tls.key_file, dir.path().join("keys/key.pem"));
}

/// The ACME pair still wins over the bootstrap pair: once the
/// authority has answered, the certificate in service is the one it
/// issued.
#[test]
fn the_acme_pair_wins_over_the_bootstrap_pair() {
	let dir = tempfile::tempdir().expect("dir");
	std::fs::create_dir_all(dir.path().join("keys")).expect("keys dir");
	let pair = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	std::fs::write(dir.path().join("keys/cert.pem"), pair.cert.pem()).expect("cert");
	std::fs::write(
		dir.path().join("keys/key.pem"),
		pair.signing_key.serialize_pem(),
	)
	.expect("key");
	write_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Acme);
	assert_eq!(served.tls.cert_file, dir.path().join("acme/cert.pem"));
}

/// The pair the operator named in `[tls]` is the one in service while
/// the authority has not answered: the bootstrap under `keys/` is the
/// last resort, for a config that names a file which is not there.
#[test]
fn the_configured_pair_wins_over_the_bootstrap_under_keys() {
	let dir = tempfile::tempdir().expect("dir");
	std::fs::create_dir_all(dir.path().join("keys")).expect("keys dir");
	let bootstrap =
		rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	std::fs::write(dir.path().join("keys/cert.pem"), bootstrap.cert.pem()).expect("cert");
	std::fs::write(
		dir.path().join("keys/key.pem"),
		bootstrap.signing_key.serialize_pem(),
	)
	.expect("key");
	let own = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	std::fs::write(dir.path().join("bootstrap.pem"), own.cert.pem()).expect("cert");
	std::fs::write(
		dir.path().join("bootstrap.key"),
		own.signing_key.serialize_pem(),
	)
	.expect("key");
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Static);
	assert_eq!(served.tls.cert_file, dir.path().join("bootstrap.pem"));
	assert_eq!(served.tls.key_file, dir.path().join("bootstrap.key"));
}

/// A kept pair whose key is missing is not presented, though its certificate
/// was issued and has not expired: the bootstrap pair is.
#[test]
fn a_previous_pair_without_its_key_is_not_presented_over_the_static_pair() {
	let dir = tempfile::tempdir().expect("dir");
	write_acme_pair(dir.path());
	write_static_pair(dir.path());
	let (cert, key) = issued_pem(2031);
	write_previous_pair(dir.path(), &cert, &key);
	std::fs::remove_file(dir.path().join("acme/prev/key.pem")).expect("the key is gone");
	break_acme_pair(dir.path());
	let served = served_tls(&config(dir.path(), true)).expect("served");
	assert_eq!(served.source, CertSource::Static);
	assert_eq!(served.tls.cert_file, dir.path().join("bootstrap.pem"));
}

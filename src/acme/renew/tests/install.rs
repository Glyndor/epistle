//! An issued pair that is not usable must not replace the one in use.

use super::*;

fn good_pair(dir: &Path) -> (String, String) {
	let (cert, key) = issued_certificate(2030, 10, 28);
	fs::create_dir_all(dir.join("acme")).expect("ACME directory");
	let (cert, key) = (cert.pem(), key.serialize_pem());
	fs::write(cert_path(dir), &cert).expect("certificate file");
	fs::write(key_path(dir), &key).expect("key file");
	(cert, key)
}

fn reloadable(cert: &str, key: &str) -> ReloadableAcceptor {
	ReloadableAcceptor::new(
		crate::tls::acceptor_from_pem(cert.as_bytes(), key.as_bytes()).expect("acceptor"),
	)
}

#[test]
fn a_chain_the_key_does_not_belong_to_leaves_the_pair_in_use_alone() {
	let dir = tempfile::tempdir().expect("directory");
	let (cert, key) = good_pair(dir.path());
	let reloadable = reloadable(&cert, &key);
	let (other_cert, _) = issued_certificate(2031, 1, 1);
	let (_, own_key) = issued_certificate(2031, 1, 1);

	let refused = install(
		dir.path(),
		&other_cert.pem(),
		&own_key.serialize_pem(),
		Some(&reloadable),
	);

	assert!(matches!(refused, Err(AcmeError::Protocol(_))));
	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("cert"),
		cert
	);
	assert_eq!(fs::read_to_string(key_path(dir.path())).expect("key"), key);
}

#[test]
fn a_chain_that_does_not_parse_leaves_the_pair_in_use_alone() {
	let dir = tempfile::tempdir().expect("directory");
	let (cert, key) = good_pair(dir.path());
	let reloadable = reloadable(&cert, &key);

	let refused = install(dir.path(), "not a certificate", &key, Some(&reloadable));

	assert!(refused.is_err());
	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("cert"),
		cert
	);
	assert_eq!(fs::read_to_string(key_path(dir.path())).expect("key"), key);
}

#[test]
fn a_good_pair_replaces_both_files_and_keeps_their_modes() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("directory");
	let (cert, key) = good_pair(dir.path());
	let reloadable = reloadable(&cert, &key);
	let (new_cert, new_key) = issued_certificate(2031, 1, 1);
	let (new_cert, new_key) = (new_cert.pem(), new_key.serialize_pem());

	install(dir.path(), &new_cert, &new_key, Some(&reloadable)).expect("install");

	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("cert"),
		new_cert
	);
	assert_eq!(
		fs::read_to_string(key_path(dir.path())).expect("key"),
		new_key
	);
	let mode = |path: PathBuf| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
	assert_eq!(mode(key_path(dir.path())), 0o600);
	assert_eq!(mode(cert_path(dir.path())), 0o644);
}

/// The certificates container presents nothing: the files are the whole
/// result, judged the same way before they replace the pair on disk.
#[test]
fn without_an_acceptor_a_good_pair_still_replaces_the_files() {
	let dir = tempfile::tempdir().expect("directory");
	good_pair(dir.path());
	let (new_cert, new_key) = issued_certificate(2031, 1, 1);
	let (new_cert, new_key) = (new_cert.pem(), new_key.serialize_pem());

	install(dir.path(), &new_cert, &new_key, None).expect("install");

	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("cert"),
		new_cert
	);
	assert_eq!(
		fs::read_to_string(key_path(dir.path())).expect("key"),
		new_key
	);
}

#[test]
fn without_an_acceptor_a_mismatched_pair_is_still_refused() {
	let dir = tempfile::tempdir().expect("directory");
	let (cert, key) = good_pair(dir.path());
	let (other_cert, _) = issued_certificate(2031, 1, 1);
	let (_, own_key) = issued_certificate(2031, 1, 1);

	let refused = install(
		dir.path(),
		&other_cert.pem(),
		&own_key.serialize_pem(),
		None,
	);

	assert!(matches!(refused, Err(AcmeError::Protocol(_))));
	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("cert"),
		cert
	);
	assert_eq!(fs::read_to_string(key_path(dir.path())).expect("key"), key);
}

/// The chain an order brings back names what was asked and is valid, and the
/// key of the order is not the one it certifies: the order's install refuses
/// it, and the pair in service stays.
#[test]
fn a_chain_for_the_ordered_names_under_another_key_is_refused_by_the_order_install() {
	let dir = tempfile::tempdir().expect("directory");
	let (cert, key) = good_pair(dir.path());
	let reloadable = reloadable(&cert, &key);
	let (other_cert, _) = issued_certificate(2031, 1, 1);
	let (_, order_key) = issued_certificate(2031, 1, 1);

	let refused = install_issued(
		dir.path(),
		&other_cert.pem(),
		&order_key.serialize_pem(),
		&["mail.example.org".to_string()],
		Some(&reloadable),
		// January 2027, inside the certificate's validity.
		1_800_000_000,
	);

	assert!(
		matches!(refused, Err(AcmeError::Protocol(_))),
		"{refused:?}"
	);
	assert_eq!(
		fs::read_to_string(cert_path(dir.path())).expect("cert"),
		cert
	);
	assert_eq!(fs::read_to_string(key_path(dir.path())).expect("key"), key);
	assert!(!previous_cert_path(dir.path()).exists());
}

/// A pair that cannot be written whole leaves the pair kept before it on
/// disk, and that pair still loads.
#[test]
fn a_pair_that_cannot_be_written_whole_leaves_the_previous_pair_usable() {
	let dir = tempfile::tempdir().expect("directory");
	let (first, first_key) = good_pair(dir.path());
	let (second, second_key) = issued_certificate(2031, 1, 1);
	let (second, second_key) = (second.pem(), second_key.serialize_pem());
	install(dir.path(), &second, &second_key, None).expect("second pair");
	assert_eq!(
		fs::read_to_string(previous_cert_path(dir.path())).expect("previous certificate"),
		first
	);
	assert_eq!(
		fs::read_to_string(previous_key_path(dir.path())).expect("previous key"),
		first_key
	);

	// The key's place is taken by a directory: the next pair cannot be
	// written whole, and the one in place is left without its key.
	fs::remove_file(key_path(dir.path())).expect("key file");
	fs::create_dir(key_path(dir.path())).expect("directory in the key's place");
	let (third, third_key) = issued_certificate(2032, 1, 1);
	let refused = install(dir.path(), &third.pem(), &third_key.serialize_pem(), None);

	assert!(refused.is_err());
	assert!(
		crate::tls::usable_pair(
			&previous_cert_path(dir.path()),
			&previous_key_path(dir.path())
		),
		"the previous pair must load from disk"
	);
	assert_eq!(
		fs::read_to_string(previous_cert_path(dir.path())).expect("previous certificate"),
		first
	);
}

/// The placeholder `init` leaves at the ACME path is not kept as the
/// previous pair: nobody issued it, so there is nothing to fall back to.
#[test]
fn a_self_issued_pair_in_place_is_not_kept_as_the_previous_pair() {
	let dir = tempfile::tempdir().expect("directory");
	fs::create_dir_all(dir.path().join("acme")).expect("ACME directory");
	let placeholder =
		rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("placeholder");
	fs::write(cert_path(dir.path()), placeholder.cert.pem()).expect("certificate file");
	fs::write(
		key_path(dir.path()),
		placeholder.signing_key.serialize_pem(),
	)
	.expect("key file");
	let (cert, key) = issued_certificate(2031, 1, 1);
	install(dir.path(), &cert.pem(), &key.serialize_pem(), None).expect("install");

	assert!(
		!previous_cert_path(dir.path()).exists() && !previous_key_path(dir.path()).exists(),
		"a placeholder is not kept as the previous pair"
	);
}

/// The kept pair is a directory of exactly its two files: no staging copy is
/// left beside it, so the two files are always replaced together.
#[test]
fn the_kept_pair_is_a_directory_of_exactly_its_two_files() {
	let dir = tempfile::tempdir().expect("directory");
	good_pair(dir.path());
	let (second, second_key) = issued_certificate(2031, 1, 1);
	install(dir.path(), &second.pem(), &second_key.serialize_pem(), None).expect("second pair");

	let mut names: Vec<String> = fs::read_dir(dir.path().join("acme/prev"))
		.expect("the kept pair")
		.map(|entry| {
			entry
				.expect("entry")
				.file_name()
				.to_string_lossy()
				.into_owned()
		})
		.collect();
	names.sort();
	assert_eq!(names, ["cert.pem", "key.pem"]);
	assert!(!dir.path().join("acme/prev.staging").exists());
}

/// A regular file named `prev`, where the kept pair is a directory, does not
/// stop a renewal: the file is replaced by the pair kept from the one in place.
#[test]
fn a_stray_file_named_prev_does_not_stop_a_renewal() {
	let dir = tempfile::tempdir().expect("directory");
	let (first, _) = good_pair(dir.path());
	fs::write(dir.path().join("acme/prev"), "stray").expect("stray file");
	let (second, second_key) = issued_certificate(2031, 1, 1);
	install(dir.path(), &second.pem(), &second_key.serialize_pem(), None)
		.expect("the renewal goes through");
	assert_eq!(
		fs::read_to_string(previous_cert_path(dir.path())).expect("previous certificate"),
		first
	);
}

/// A stray file named `prev.staging` is removed before the staged pair is
/// written, so it does not stop a renewal either.
#[test]
fn a_stray_file_named_prev_staging_does_not_stop_a_renewal() {
	let dir = tempfile::tempdir().expect("directory");
	good_pair(dir.path());
	fs::write(dir.path().join("acme/prev.staging"), "stray").expect("stray file");
	let (second, second_key) = issued_certificate(2031, 1, 1);
	install(dir.path(), &second.pem(), &second_key.serialize_pem(), None)
		.expect("the renewal goes through");
	assert!(previous_cert_path(dir.path()).exists());
}

/// A swap that cannot put the staged directory in place leaves the kept pair
/// where it was, and nothing is left under the backup name.
#[test]
fn a_failed_swap_leaves_the_kept_pair_in_place() {
	let dir = tempfile::tempdir().expect("directory");
	let (first, _) = good_pair(dir.path());
	let (second, second_key) = issued_certificate(2031, 1, 1);
	install(dir.path(), &second.pem(), &second_key.serialize_pem(), None).expect("second pair");
	let previous = previous_dir(dir.path());
	let missing_staging = dir.path().join("acme/prev.missing");
	let refused = put_in_place(&missing_staging, &previous, &previous.with_extension("old"));
	assert!(refused.is_err());
	assert_eq!(
		fs::read_to_string(previous_cert_path(dir.path())).expect("previous certificate"),
		first
	);
	assert!(!previous.with_extension("old").exists());
}

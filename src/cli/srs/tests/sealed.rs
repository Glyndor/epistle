use std::os::unix::fs::PermissionsExt;

use super::*;

/// The `[storage]` section of a host that seals at rest, with its key file.
fn at_rest() -> (tempfile::TempDir, String) {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().canonicalize().expect("canonical").join("key");
	std::fs::write(&key, crate::storage::generate_key_base64().expect("csprng")).expect("key");
	std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
	let section = format!("[storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n");
	(dir, section)
}

#[test]
fn a_split_writes_the_new_domain_secrets_sealed() {
	let (_dir, storage) = at_rest();
	let body = format!("{}{storage}", two_domains_on(&fresh()));

	let run = run_srs(&body, &["split"], false);

	run.result.as_ref().expect("split");
	let config = loaded(&run);
	for domain in &config.srs_domain {
		assert!(!run.after.contains(&domain.secret), "{}", domain.name);
	}
	assert_eq!(run.after.matches("enc:v1:").count(), 2);
}

#[test]
fn a_rotation_seals_the_new_secret_and_the_one_it_keeps() {
	let (_dir, storage) = at_rest();
	let old = fresh();
	let body = format!(
		"domains = ['a.example']\n{storage}[[srs_domain]]\nname = 'a.example'\nsecret = '{old}'\n"
	);

	let run = run_srs(&body, &["rotate", "a.example"], false);

	run.result.as_ref().expect("rotate");
	assert!(!run.after.contains(&old));
	assert_eq!(run.after.matches("enc:v1:").count(), 2);
}

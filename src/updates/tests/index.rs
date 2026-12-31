use super::*;

#[test]
fn an_index_signed_with_the_key_is_read() {
	let signer = Signer::new();
	let published = sample(10, &[("1.0.0", 5, false)]);
	let body = serde_json::to_vec(&published).expect("index");
	let read = open(&body, &signer.sign(&body), &signer.key());
	assert_eq!(read, Ok(published));
}

#[test]
fn another_key_or_an_altered_body_is_refused() {
	let signer = Signer::new();
	let body = serde_json::to_vec(&sample(10, &[("1.0.0", 5, false)])).expect("index");
	let signature = signer.sign(&body);
	assert_eq!(
		open(&body, &signature, &Signer::new().key()),
		Err(Rejected::Signature)
	);
	let mut altered = body.clone();
	altered.push(b' ');
	assert_eq!(
		open(&altered, &signature, &signer.key()),
		Err(Rejected::Signature)
	);
	assert_eq!(open(&body, &[], &signer.key()), Err(Rejected::Signature));
}

#[test]
fn a_signed_index_with_a_version_that_does_not_parse_is_refused() {
	let signer = Signer::new();
	let body = serde_json::to_vec(&sample(10, &[("1.0", 5, false)])).expect("index");
	assert_eq!(
		open(&body, &signer.sign(&body), &signer.key()),
		Err(Rejected::Version("1.0".to_string()))
	);
}

#[test]
fn a_body_over_the_limit_is_refused_even_when_signed() {
	let signer = Signer::new();
	let body = vec![b' '; MAX_BODY + 1];
	assert_eq!(
		open(&body, &signer.sign(&body), &signer.key()),
		Err(Rejected::TooLarge)
	);
}

#[test]
fn the_binary_carries_the_key_the_repository_pins() {
	let pinned = include_str!("../../../.github/release/ed25519-public-key.b64");
	assert_eq!(pinned.trim().trim_end_matches('='), RELEASE_KEY);
	assert_eq!(release_key().len(), 32);
}

#[test]
fn a_pre_release_comes_before_its_release() {
	let version = |text: &str| Version::parse(text).expect(text);
	assert!(version("1.2.0-rc.1") < version("1.2.0"));
	assert!(version("1.2.0") < version("1.10.0"));
	for text in ["1.2", "1.2.3.4", "v1.2.3", "1.+2.3", "1.2.3-", "1.2.3-a b"] {
		assert!(Version::parse(text).is_none(), "{text}");
	}
}

#[test]
fn a_pre_release_is_never_offered() {
	let found = standing(
		&sample(10, &[("1.0.0", 1, false), ("2.0.0-rc.1", 2, true)]),
		"1.0.0",
	);
	assert!(!found.available);
	assert_eq!(found.latest.as_deref(), Some("1.0.0"));
	assert_eq!(found.security, None);
}

#[test]
fn a_security_release_this_server_lacks_is_reported_from_the_oldest() {
	let index = sample(
		10,
		&[
			("1.0.1", 100, true),
			("1.0.2", 200, true),
			("1.1.0", 300, false),
		],
	);
	let found = standing(&index, "1.0.0");
	assert!(found.available);
	assert_eq!(found.latest.as_deref(), Some("1.1.0"));
	assert_eq!(found.note, "note of 1.1.0");
	assert_eq!(found.security_since, Some(100));
	assert_eq!(
		found.security.map(|release| release.version).as_deref(),
		Some("1.0.2")
	);
	assert_eq!(standing(&index, "1.0.2").security, None);
}

#[test]
fn the_upgrade_command_follows_the_package_system_of_the_host() {
	let root = tempfile::tempdir().expect("tempdir");
	assert_eq!(upgrade_command(root.path()), None);
	let pacman = root.path().join("var/lib/pacman/local");
	std::fs::create_dir_all(pacman.join("epistle-panel-1.0.0-1")).expect("panel");
	assert_eq!(
		upgrade_command(root.path()),
		None,
		"the panel is not the server"
	);
	std::fs::create_dir_all(pacman.join("epistle-1.0.0-1")).expect("server");
	assert_eq!(
		upgrade_command(root.path()),
		Some("sudo pacman -Syu epistle")
	);
	let dpkg = root.path().join("var/lib/dpkg/info");
	std::fs::create_dir_all(&dpkg).expect("dpkg");
	std::fs::write(dpkg.join("epistle.list"), "").expect("list");
	assert_eq!(
		upgrade_command(root.path()),
		Some("sudo apt update && sudo apt install --only-upgrade epistle")
	);
}

#[test]
fn a_host_with_only_dnf_or_only_zypper_gets_its_own_command() {
	for (binary, command) in [
		("usr/bin/dnf", "sudo dnf upgrade epistle"),
		("usr/bin/zypper", "sudo zypper update epistle"),
	] {
		let root = tempfile::tempdir().expect("tempdir");
		std::fs::create_dir_all(root.path().join("usr/bin")).expect("bin");
		std::fs::write(root.path().join(binary), "").expect("binary");
		assert_eq!(upgrade_command(root.path()), Some(command));
	}
}

//! Which domains' own keys the server rotates: each domain on its own, held
//! back only by its own zone.

use super::super::DnsWrite;
use super::super::domain_rotation::{DomainRotationPlan, decide_domain_rotation};
use crate::config::Config;

const BASE: &str = "hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n";

/// A token nobody wrote down, built at run time.
fn token() -> String {
	format!("token = \"{}\"\n", uuid::Uuid::new_v4().simple())
}

fn plan(dns: &str) -> DomainRotationPlan {
	let config: Config = toml::from_str(&format!(
		"{BASE}domains = ['a.example.org', 'b.example.org', 'other.net']\n\
		 [dkim]\nselector = 's1'\nkey_file = '/etc/mail/dkim.pem'\n\
		 [[dkim.domain]]\nname = 'B.example.org'\nselector = 'own1'\nkey_file = '/etc/mail/b.pem'\n\
		 [[dkim.domain]]\nname = 'other.net'\nselector = 'own1'\nkey_file = '/etc/mail/net.pem'\n{dns}"
	))
	.expect("parses");
	decide_domain_rotation(&config, &DnsWrite::Direct)
}

#[test]
fn a_domain_outside_the_zone_does_not_hold_back_one_inside_it() {
	let plan = plan(&format!(
		"[dns]\nprovider = \"cloudflare\"\nzone = \"example.org\"\n{}",
		token()
	));
	assert_eq!(plan.rotating, ["b.example.org"]);
	assert_eq!(plan.unmanaged, ["other.net"]);
}

#[test]
fn every_domain_with_a_publishing_zone_rotates() {
	let plan = plan(&format!(
		"[[dns]]\nprovider = \"cloudflare\"\nzone = \"example.org\"\n{}\
		 [[dns]]\nprovider = \"cloudflare\"\nzone = \"other.net\"\n{}",
		token(),
		token()
	));
	assert_eq!(plan.rotating, ["b.example.org", "other.net"]);
	assert!(plan.unmanaged.is_empty());
}

#[test]
fn a_manual_zone_does_not_rotate_its_domain() {
	let plan = plan(&format!(
		"[[dns]]\nprovider = \"cloudflare\"\nzone = \"example.org\"\n{}\
		 [[dns]]\nprovider = \"manual\"\nzone = \"other.net\"\n",
		token()
	));
	assert_eq!(plan.rotating, ["b.example.org"]);
	assert_eq!(plan.unmanaged, ["other.net"]);
}

#[test]
fn without_dns_no_domain_rotates() {
	let plan = plan("");
	assert!(plan.rotating.is_empty());
	assert_eq!(plan.unmanaged, ["b.example.org", "other.net"]);
}

/// The rotation is made with no runtime, so nothing is started, and it holds
/// the provider built from the token file as it could be read then.
#[test]
fn a_rotation_is_made_from_the_token_file_and_not_started() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key_file = dir.path().join("own.pem");
	let (pem, _) = crate::dkim::generate_key().expect("key");
	std::fs::write(&key_file, pem).expect("write key");
	let token_file = dir.path().join("token");
	std::fs::write(&token_file, uuid::Uuid::new_v4().simple().to_string()).expect("token");
	// A secret file the server reads is one its owner alone can read.
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))
			.expect("private");
	}
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '{data}'\ndomains = ['example.org']\n\
		 [dkim]\nselector = 's1'\nkey_file = '{key}'\n\
		 [[dkim.domain]]\nname = 'example.org'\nselector = 'own1'\nkey_file = '{key}'\n\
		 [dns]\nprovider = 'cloudflare'\nzone = 'example.org'\ntoken_file = '{token}'\n",
		data = dir.path().display(),
		key = key_file.display(),
		token = token_file.display(),
	))
	.expect("parses");
	let signer = crate::dkim::Signer::load("own1", &key_file).expect("load");
	let signers = [crate::dkim::DomainSigner {
		domain: "example.org".to_string(),
		signer: crate::dkim::ReloadableSigner::new(std::sync::Arc::new(signer)),
	}];
	let live = crate::editable::LiveConfig::new(config.clone());

	let rotations =
		super::super::prepare_domain_rotations(&config, &signers, None, &DnsWrite::Direct, &live);

	assert_eq!(rotations.len(), 1);
}

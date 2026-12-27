//! The domains the certificates role serves: the ones the domain state file
//! hosts, which `certs` reads from the configuration file it starts with.

use super::*;
use crate::cli::init::certs_config;
use crate::domain::state::{DomainsFile, HostedDomain};

/// The configuration `mail` serves, whose `domains` lists only `example.org`,
/// with `acme` as the `[acme]` names.
fn served(data_dir: &std::path::Path, acme: &str) -> String {
	format!(
		"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n\
		 [acme]\ndirectory_url = 'https://acme.invalid/dir'\ndomains = [{acme}]\n\
		 challenge = 'dns-01'\n\
		 [dns]\nprovider = 'cloudflare'\nzone = 'example.org'\ntoken_env = 'EPI_DNS_TOKEN'\n",
		data_dir.display()
	)
}

/// The configuration the container loads from the file written for `state`,
/// in a directory that has no state file of its own.
fn container_config(acme: &str, state: Option<&DomainsFile>) -> Result<Config, String> {
	let root = tempfile::tempdir().expect("directory");
	let text =
		certs_config::render(&served(&root.path().join("data"), acme), state).expect("render");
	let file = root.path().join("mail.toml");
	std::fs::write(&file, text).expect("write");
	std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("mode");
	crate::cli::serve::load(&file, crate::cli::serve::ServeRole::Certs)
		.map_err(|error| error.to_string())
}

#[test]
fn a_domain_the_state_file_adds_is_served_by_the_certificates_role() {
	let state = DomainsFile {
		domains: vec![
			HostedDomain::new("example.org"),
			HostedDomain::new("new.example"),
		],
		..Default::default()
	};
	let config = container_config("'mail.example.org', 'mta-sts.new.example'", Some(&state))
		.expect("the certificates role loads the file");
	requirements(&config).expect("the role starts with the file");
	let domains = served_domains(&config);
	assert!(
		domains.iter().any(|domain| domain == "new.example"),
		"{domains:?}"
	);
}

#[test]
fn without_a_state_file_the_configuration_names_are_served_as_before() {
	let config = container_config("'mail.example.org'", None).expect("the file loads");
	assert_eq!(served_domains(&config), vec!["example.org".to_string()]);
}

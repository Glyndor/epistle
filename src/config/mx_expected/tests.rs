//! Loading `mx_expected`.

use crate::config::Config;

fn config(extra: &str) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n{extra}"
	))
	.expect("config")
}

#[test]
fn the_exchangers_of_a_domain_are_found_whatever_its_case() {
	let config = config("[mx_expected]\n'Example.ORG' = ['gw.example.net']\n");
	assert_eq!(config.mx_expected_for("example.org"), ["gw.example.net"]);
	assert!(config.mx_expected_for("example.net").is_empty());
}

#[test]
fn an_exchanger_that_is_not_a_name_is_refused() {
	let refused = config("[mx_expected]\n'example.org' = ['gw example']\n")
		.validate_mx_expected()
		.expect_err("not a name");
	assert!(refused.to_string().contains("mx_expected"), "{refused}");
}

#[test]
fn a_domain_listed_twice_is_refused() {
	let refused = config(
		"[mx_expected]\n'example.org' = ['gw.example.net']\n'Example.org' = ['gw2.example.net']\n",
	)
	.validate_mx_expected()
	.expect_err("listed twice");
	assert!(refused.to_string().contains("duplicate"), "{refused}");
}

#[test]
fn validating_the_configuration_checks_the_exchangers() {
	config("[mx_expected]\n'example.org' = ['gw.example.net']\n")
		.validate()
		.expect("a valid entry");
	for extra in [
		"[mx_expected]\n'example.org' = ['gw example']\n",
		"[mx_expected]\n'example.org' = ['gw.example.net']\n'Example.org' = ['gw.example.net']\n",
	] {
		let refused = config(extra).validate().expect_err(extra);
		assert!(refused.to_string().contains("mx_expected"), "{refused}");
	}
}

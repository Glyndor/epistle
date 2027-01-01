//! How a relay rule says its connection is encrypted.

use super::*;

fn relay(extra: &str) -> Transport {
	toml::from_str(&format!(
		"kind = \"relay\"\nhost = \"smtp.example.net\"\nport = 25\n{extra}"
	))
	.expect("the rule parses")
}

#[test]
fn an_absent_tls_key_means_what_starttls_says() {
	for (extra, mode) in [
		("", RelayTls::Opportunistic),
		("starttls = false", RelayTls::Opportunistic),
		("starttls = true", RelayTls::Starttls),
		("tls = \"starttls\"", RelayTls::Starttls),
		("tls = \"implicit\"", RelayTls::Implicit),
		("tls = \"opportunistic\"", RelayTls::Opportunistic),
	] {
		let rule = relay(extra);
		assert_eq!(rule.tls_mode(), mode, "{extra}");
		assert!(rule.validate().is_ok(), "{extra}");
	}
}

#[test]
fn writing_both_tls_and_starttls_is_refused() {
	for extra in [
		"tls = \"implicit\"\nstarttls = true",
		"tls = \"starttls\"\nstarttls = true",
		"tls = \"opportunistic\"\nstarttls = false",
	] {
		let error = relay(extra).validate().expect_err(extra);
		assert!(error.contains("not both"), "{error}");
	}
}

#[test]
fn auth_needs_a_mode_that_makes_tls_mandatory() {
	for mode in ["starttls", "implicit"] {
		let rule = relay(&format!("tls = \"{mode}\"\nusername = \"u\""));
		assert!(rule.validate().is_ok(), "{mode}");
	}
	let error = relay("tls = \"opportunistic\"\nusername = \"u\"")
		.validate()
		.expect_err("credentials could cross in clear");
	assert!(error.contains("AUTH"), "{error}");
}

#[test]
fn a_direct_rule_takes_no_tls_key() {
	let rule: Transport = toml::from_str("tls = \"implicit\"").expect("parse");
	let error = rule.validate().expect_err("tls on a direct rule");
	assert!(error.contains("tls"), "{error}");
}

#[test]
fn only_the_crossed_port_pairings_are_warned_about() {
	for (port, mode, warned) in [
		(465, "starttls", true),
		(587, "implicit", true),
		(465, "implicit", false),
		(587, "starttls", false),
		(465, "opportunistic", false),
		(2525, "implicit", false),
	] {
		let mut rule = relay(&format!("tls = \"{mode}\""));
		rule.port = Some(port);
		assert!(rule.validate().is_ok(), "{port} {mode} still loads");
		let warning = rule.port_pairing_warning();
		assert_eq!(warning.is_some(), warned, "{port} {mode}: {warning:?}");
		if let Some(warning) = warning {
			assert!(
				warning.contains("port 465 with tls = \"implicit\"")
					&& warning.contains("port 587 with tls = \"starttls\""),
				"{warning}"
			);
		}
	}
}

/// The error of a relay rule whose `tls` value is not a mode.
fn refused(tls: &str) -> String {
	match toml::from_str::<Transport>(&format!(
		"kind = \"relay\"\nhost = \"smtp.example.net\"\nport = 25\ntls = \"{tls}\"\n"
	)) {
		Ok(_) => panic!("the value {tls} is accepted"),
		Err(error) => error.to_string(),
	}
}

#[test]
fn a_tls_mode_in_another_case_is_refused_naming_the_value() {
	assert!(
		refused("Implicit").contains("Implicit"),
		"{}",
		refused("Implicit")
	);
}

#[test]
fn an_ssl_tls_mode_is_refused_naming_the_value() {
	assert!(refused("ssl").contains("ssl"), "{}", refused("ssl"));
}

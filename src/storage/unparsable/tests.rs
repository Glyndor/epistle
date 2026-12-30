//! The messages of files that do not parse name the file and the place, and
//! never the value that a secret was written as.

use super::{json_place, toml_place, unparsable, without_values};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Totp {
	totp_secret: u32,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Keys {
	api_key: u32,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Grant {
	expires: u64,
}

#[test]
fn totp_secret_in_toml_is_not_quoted() {
	const SECRET: &str = "JBSWY3DPEHPK3PXP";
	let text = format!("name = \"ops\"\ntotp_secret = \"{SECRET}\"\n");
	let error = toml::from_str::<Totp>(&text).expect_err("the secret is not a number");
	assert!(error.to_string().contains(SECRET));
	let message = unparsable("accounts.toml", toml_place(&text, &error));
	assert!(message.starts_with("accounts.toml cannot be parsed at line 2, column "));
	assert!(!message.contains(SECRET));
}

#[test]
fn api_key_in_json_is_not_quoted() {
	const KEY: &str = "epk_live_0123456789abcdef";
	let text = format!("{{\n  \"api_key\": \"{KEY}\"\n}}");
	let error = serde_json::from_str::<Keys>(&text).expect_err("the key is not a number");
	assert!(error.to_string().contains(KEY));
	let message = unparsable("keys.json", json_place(&error));
	assert!(message.starts_with("keys.json cannot be parsed at line 2, column "));
	assert!(!message.contains(KEY));
}

#[test]
fn dns_provider_token_in_toml_is_not_quoted() {
	const TOKEN: &str = "cf-token-9f8e7d6c5b4a";
	let text = format!("provider = \"cloudflare\"\ntoken = \"{TOKEN}\n");
	let error = toml::from_str::<toml::Table>(&text).expect_err("the string is not closed");
	let message = unparsable("dns-credentials.toml", toml_place(&text, &error));
	assert!(message.starts_with("dns-credentials.toml cannot be parsed at line 2, column "));
	assert!(!message.contains(TOKEN));
}

#[test]
fn oauth_grant_in_json_is_not_quoted() {
	const GRANT: &str = "ya29.grant-material-5566";
	let text = format!("{{\n  \"grant\": \"{GRANT}\",\n  \"expires\": \"{GRANT}\"\n}}");
	let error = serde_json::from_str::<Grant>(&text).expect_err("the expiry is not a number");
	assert!(error.to_string().contains(GRANT));
	let message = unparsable("grants.json", json_place(&error));
	assert!(message.starts_with("grants.json cannot be parsed at line 3, column "));
	assert!(!message.contains(GRANT));
}

#[test]
fn mail_toml_password_is_not_quoted() {
	const PASSWORD: &str = "hunter2-smtp-pass";
	let raw = format!("hostname = \"mx.example.org\"\ndefault_list_id = \"{PASSWORD}\"\n");
	let error = crate::config::Config::parse_text(&raw, Path::new("mail.toml"))
		.err()
		.expect("the value is not a boolean");
	let message = error.to_string();
	assert!(message.contains("mail.toml"));
	assert!(message.contains("line 2, column "));
	assert!(!message.contains(PASSWORD));
}

#[test]
fn aliases_file_token_is_not_quoted() {
	const TOKEN: &str = "sk-SECRET-7731";
	let text = format!("alias = \"{TOKEN}\n");
	let error = crate::aliases::AliasesFile::parse(&text)
		.err()
		.expect("the string is not closed");
	let message = error.to_string();
	assert!(message.starts_with("address-aliases.toml cannot be parsed at line 1, column "));
	assert!(!message.contains(TOKEN));
}

#[test]
fn without_values_keeps_the_kind_and_the_expected_type() {
	assert_eq!(
		without_values("invalid type: string \"hunter2\", expected u16"),
		"invalid type: string, expected u16"
	);
	assert_eq!(
		without_values("invalid value: integer `4242`, expected a valid port"),
		"invalid value: integer, expected a valid port"
	);
	assert_eq!(
		without_values("expected an equals, found a newline"),
		"expected an equals, found a newline"
	);
}

#[test]
fn without_values_keeps_an_unknown_variant_name() {
	assert_eq!(
		without_values("unknown variant `plan`, expected one of `plain`, `tls`"),
		"unknown variant `plan`, expected one of `plain`, `tls`"
	);
}

#[test]
fn a_parser_without_a_place_names_only_the_file() {
	assert_eq!(
		unparsable("accounts.toml", None),
		"accounts.toml cannot be parsed; repair or remove it"
	);
}

#[test]
fn a_value_that_contains_expected_is_not_kept() {
	let reason = "invalid value: string \"pw, expected top-secret\", expected a boolean";
	let kept = without_values(reason);
	assert_eq!(kept, "invalid value: string, expected a boolean");
	assert!(!kept.contains("top-secret"));
}

#[test]
fn a_quoted_value_keeps_nothing_of_itself() {
	let cases = [
		r#"invalid type: string "a \"top-secret\" b", expected u16"#,
		"invalid type: string \"a `top-secret` b\", expected u16",
		"invalid type: string \"pw, expected top-secret\", expected u16",
		"invalid type: string \"pw\ntop-secret\", expected u16",
		"invalid type: string \"pw\nin `top-secret`\", expected u16",
	];
	for message in cases {
		assert_eq!(
			without_values(message),
			"invalid type: string, expected u16",
			"{message}"
		);
	}
	assert_eq!(
		without_values("invalid type: string \"top-secret\", expected u16\nin `smtp.port`"),
		"invalid type: string, expected u16\nin `smtp.port`"
	);
}

#[test]
fn a_value_that_is_not_closed_leaves_only_its_kind() {
	let cases = [
		"invalid type: string \"pw, expected top-secret",
		r#"invalid type: string "pw\", expected top-secret"#,
		"invalid type: string \"pw\nin `top-secret`",
		"invalid type: string `pw, expected top-secret",
	];
	for message in cases {
		assert_eq!(without_values(message), "invalid type: string", "{message}");
	}
}

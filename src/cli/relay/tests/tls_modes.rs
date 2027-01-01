//! How `relay add` writes the encryption mode, and how `relay list` and
//! `relay show` report it.

use super::base::{no_restart, parse};
use super::*;
use crate::cli::resource::test_config;

/// What one run of `relay` printed, and the rules file it left behind.
struct Written {
	out: String,
	after: String,
}

/// Run `args` against `rules`, the whole rules file, and check that the file
/// loads afterwards.
fn execute(rules: &str, args: &[&str], stdin: &str) -> Written {
	let (_dir, file) = test_config(rules);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let result = execute_with(
		file.path(),
		parse(args),
		false,
		false,
		&mut std::io::BufReader::new(stdin.as_bytes()),
		&mut out,
		&mut status,
		no_restart,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	Config::load(file.path()).expect("the rules file loads");
	Written {
		out: String::from_utf8(out).unwrap(),
		after: std::fs::read_to_string(file.path()).unwrap(),
	}
}

const IMPLICIT_RULE: &str =
	"\n[[transport]]\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 465\ntls = 'implicit'\n";

#[test]
fn tls_starttls_over_an_implicit_rule_leaves_one_key() {
	let written = execute(
		IMPLICIT_RULE,
		&["add", "--host", "h.example.net", "--tls", "starttls"],
		"",
	);
	assert!(
		written.after.contains("starttls = true\n"),
		"{}",
		written.after
	);
	assert!(!written.after.contains("implicit"), "{}", written.after);
}

#[test]
fn add_without_a_tls_flag_over_an_implicit_rule_with_credentials_drops_all_of_it() {
	let rules = "\n[[transport]]\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 465\ntls = 'implicit'\nusername = 'u'\npassword = 'p-secret'\n";
	let written = execute(rules, &["add", "--host", "h.example.net"], "");
	assert!(!written.after.contains("tls ="), "{}", written.after);
	assert!(!written.after.contains("starttls"), "{}", written.after);
	assert!(written.after.contains("port = 25\n"), "{}", written.after);
	assert!(!written.after.contains("username"), "{}", written.after);
	assert!(!written.after.contains("password"), "{}", written.after);
	assert!(!written.after.contains("p-secret"), "{}", written.after);
}

#[test]
fn a_tls_mode_that_is_not_named_is_refused_by_the_parser() {
	let parsed = <crate::cli::Cli as clap::Parser>::try_parse_from([
		"epistle",
		"relay",
		"add",
		"--host",
		"h.example.net",
		"--tls",
		"bogus",
	]);
	assert_eq!(
		parsed.err().map(|error| error.kind()),
		Some(clap::error::ErrorKind::InvalidValue)
	);
}

/// The `tls` field of the JSON that `command` prints for `rules`: of the
/// first rule for `list`, of the rule itself for `show`.
fn json_tls(rules: &str, command: &str) -> serde_json::Value {
	let written = execute(rules, &[command, "--json"], "");
	let value: serde_json::Value = serde_json::from_str(&written.out).expect("JSON output");
	let rule = if command == "list" { &value[0] } else { &value };
	rule["tls"].clone()
}

#[test]
fn the_json_of_an_implicit_rule_says_implicit_in_its_tls_field() {
	for command in ["list", "show"] {
		assert_eq!(json_tls(IMPLICIT_RULE, command), "implicit", "{command}");
	}
}

#[test]
fn the_json_of_an_opportunistic_rule_says_opportunistic_in_its_tls_field() {
	let rules = "\n[[transport]]\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 25\ntls = 'opportunistic'\n";
	for command in ["list", "show"] {
		assert_eq!(json_tls(rules, command), "opportunistic", "{command}");
	}
}

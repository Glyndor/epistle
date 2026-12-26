//! The variables a provider reads its secret and its consumer key from have to
//! reach the container that holds the credential, as the token variable does,
//! and they leave it with the entry that named them.

use super::base::EnvVar;
use super::write::{action_of, stack, unset_of};
use super::*;
use clap::Parser;

/// A variable no other test uses, so the environment this test reads is the
/// one it expects: the environment is process-global.
const SECRET: &str = "EPISTLE_TEST_S3_AWS_SECRET";

/// The `set` arguments of a route 53 entry that reads its secret from `SECRET`.
fn route53_args() -> Vec<&'static str> {
	vec![
		"--access-key",
		"AKIAEXAMPLE",
		"--secret-key-env",
		SECRET,
		"--hosted-zone-id",
		"Z1",
	]
}

fn mail_environment(compose: &std::path::Path) -> serde_json::Value {
	let document: serde_json::Value =
		serde_json::from_str(&std::fs::read_to_string(compose).unwrap()).unwrap();
	document["services"]["mail"]["environment"].clone()
}

#[test]
fn set_forwards_the_secret_key_variable_to_the_container() {
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let result = execute_with(
		&path,
		action_of("route53", &route53_args()),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		mail_environment(&compose)[SECRET],
		format!("${{{SECRET}}}"),
		"the variable has to reach the container that writes the zone"
	);
}

#[test]
fn unset_takes_the_secret_key_variable_back_out_of_the_container() {
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let set = execute_with(
		&path,
		action_of("route53", &route53_args()),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(set.unwrap(), ExitCode::SUCCESS);
	let result = execute_with(
		&path,
		unset_of("example.org"),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	assert!(
		mail_environment(&compose).get(SECRET).is_none(),
		"a variable no entry reads any more is not forwarded"
	);
}

/// The `set` command for a route 53 entry on `zone`, reading `SECRET`.
fn route53_set(zone: &str) -> DnsCli {
	let mut full = vec![
		"epistle", "dns", "provider", "set", "route53", "--zone", zone,
	];
	full.extend(route53_args());
	let crate::cli::Command::Dns { action, .. } =
		crate::cli::Cli::try_parse_from(full).unwrap().command
	else {
		unreachable!("dns arguments must select the dns command")
	};
	action
}

#[test]
fn a_variable_another_zone_reads_stays_until_that_zone_goes() {
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	for zone in ["a.org", "b.org"] {
		let result = execute_with(
			&path,
			route53_set(zone),
			false,
			false,
			&mut out,
			&mut status,
			|_, _| ExitCode::SUCCESS,
		);
		assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	}
	let expected = format!("${{{SECRET}}}");
	assert_eq!(mail_environment(&compose)[SECRET], expected);
	let result = execute_with(
		&path,
		unset_of("a.org"),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		mail_environment(&compose)[SECRET],
		expected,
		"b.org still reads the variable, so the container keeps it"
	);
	let result = execute_with(
		&path,
		unset_of("b.org"),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	assert!(mail_environment(&compose).get(SECRET).is_none());
}

/// A variable no other test uses for the OVH consumer key.
const CONSUMER: &str = "EPISTLE_TEST_S3_OVH_CONSUMER";

/// A variable no other test sets: the warning for it is the one under test.
const UNSET_SECRET: &str = "EPISTLE_TEST_S3_UNSET_SECRET";

/// The `set` command for an OVH entry on `zone`, reading the secret from
/// `SECRET` and the consumer key from `CONSUMER`.
fn ovh_set(zone: &str) -> DnsCli {
	let crate::cli::Command::Dns { action, .. } = crate::cli::Cli::try_parse_from([
		"epistle",
		"dns",
		"provider",
		"set",
		"ovh",
		"--zone",
		zone,
		"--access-key",
		"K",
		"--secret-key-env",
		SECRET,
		"--consumer-key-env",
		CONSUMER,
		"--endpoint",
		"ovh-eu",
	])
	.unwrap()
	.command
	else {
		unreachable!("dns arguments must select the dns command")
	};
	action
}

/// A consumer key variable that is set reaches the container with no warning.
#[test]
fn set_forwards_the_consumer_key_variable_without_a_warning() {
	let _secret = EnvVar::set(SECRET, "secret-value");
	let _consumer = EnvVar::set(CONSUMER, "consumer-value");
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let result = execute_with(
		&path,
		ovh_set("example.org"),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		mail_environment(&compose)[CONSUMER],
		format!("${{{CONSUMER}}}"),
		"the consumer key variable has to reach the container"
	);
	let printed = String::from_utf8(status).unwrap();
	assert!(
		!printed.contains("warning"),
		"a set variable is not reported: {printed}"
	);
}

/// An unset secret key variable is saved with a warning that names it, and
/// the container still gets the forwarding; no value is printed.
#[test]
fn set_warns_about_an_unset_secret_key_variable_and_saves_the_provider() {
	let _unset = EnvVar::unset(UNSET_SECRET);
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let result = execute_with(
		&path,
		action_of(
			"route53",
			&[
				"--access-key",
				"AKIAEXAMPLE",
				"--secret-key-env",
				UNSET_SECRET,
				"--hosted-zone-id",
				"Z1",
			],
		),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	let printed = String::from_utf8(status).unwrap();
	assert!(
		printed.contains("warning:") && printed.contains(UNSET_SECRET),
		"the warning has to name the variable: {printed}"
	);
	assert!(
		std::fs::read_to_string(&path).unwrap().contains("route53"),
		"the provider is saved although the variable is unset"
	);
	assert_eq!(
		mail_environment(&compose)[UNSET_SECRET],
		format!("${{{UNSET_SECRET}}}")
	);
}

/// Setting the same secret key variable again for its zone leaves it
/// forwarded: the removal of the old entry runs before the new one adds it.
#[test]
fn setting_the_same_secret_key_variable_again_keeps_it_forwarded() {
	let _secret = EnvVar::set(SECRET, "secret-value");
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	for _ in 0..2 {
		let result = execute_with(
			&path,
			route53_set("a.org"),
			false,
			false,
			&mut out,
			&mut status,
			|_, _| ExitCode::SUCCESS,
		);
		assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	}
	assert_eq!(
		mail_environment(&compose)[SECRET],
		format!("${{{SECRET}}}"),
		"the second set has to leave the variable forwarded"
	);
}

/// Unsetting the zone whose entry reads a consumer key takes the variable
/// out of the container, since no other zone reads it.
#[test]
fn unset_takes_the_consumer_key_variable_back_out_of_the_container() {
	let _secret = EnvVar::set(SECRET, "secret-value");
	let _consumer = EnvVar::set(CONSUMER, "consumer-value");
	let (_dir, path, compose) = stack();
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let set = execute_with(
		&path,
		ovh_set("example.org"),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(set.unwrap(), ExitCode::SUCCESS);
	assert!(mail_environment(&compose).get(CONSUMER).is_some());
	let result = execute_with(
		&path,
		unset_of("example.org"),
		false,
		false,
		&mut out,
		&mut status,
		|_, _| ExitCode::SUCCESS,
	);
	assert_eq!(result.unwrap(), ExitCode::SUCCESS);
	assert!(
		mail_environment(&compose).get(CONSUMER).is_none(),
		"a consumer key no entry reads any more is not forwarded"
	);
}

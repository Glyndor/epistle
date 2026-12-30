//! Tests for the `${VAR}` expansion of the raw configuration file.

use super::*;

#[test]
fn expands_environment_variables() {
	// SAFETY: the variable name is unique to this test, so no other test
	// reads or writes it concurrently.
	unsafe { std::env::set_var("EPISTLE_TEST_HOSTNAME", "mail.expanded.example") };
	let file = write_temp(
		r#"
hostname = "${EPISTLE_TEST_HOSTNAME}"
data_dir = "/var/lib/mail"
"#,
	);
	let config = Config::load(file.path()).expect("config loads");
	assert_eq!(config.hostname, "mail.expanded.example");
	// SAFETY: same uniquely-named variable as set above.
	unsafe { std::env::remove_var("EPISTLE_TEST_HOSTNAME") };
}

#[test]
fn a_parse_error_names_no_substituted_value() {
	// SAFETY: the variable name is unique to this test, so no other test
	// reads or writes it concurrently.
	unsafe { std::env::set_var("EPISTLE_TEST_PARSE_SECRET", "s3cr3t\\q") };
	let file =
		write_temp("hostname = \"${EPISTLE_TEST_PARSE_SECRET}\"\ndata_dir = \"/var/lib/mail\"\n");
	let error = Config::load(file.path()).expect_err("the value is not valid TOML");
	// SAFETY: same uniquely-named variable as set above.
	unsafe { std::env::remove_var("EPISTLE_TEST_PARSE_SECRET") };
	assert!(!error.to_string().contains("s3cr3t"), "{error}");
}

#[test]
fn a_type_error_names_no_substituted_value() {
	// SAFETY: the variable name is unique to this test, so no other test
	// reads or writes it concurrently.
	unsafe { std::env::set_var("EPISTLE_TEST_PARSE_NUMBER", "s3cr3t") };
	let file = write_temp(
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
		 max_message_size = \"${EPISTLE_TEST_PARSE_NUMBER}\"\n",
	);
	let error = Config::load(file.path()).expect_err("a string is not a size");
	// SAFETY: same uniquely-named variable as set above.
	unsafe { std::env::remove_var("EPISTLE_TEST_PARSE_NUMBER") };
	assert!(!error.to_string().contains("s3cr3t"), "{error}");
}

#[test]
fn a_type_error_names_no_escaped_substituted_value() {
	// SAFETY: the variable name is unique to this test, so no other test
	// reads or writes it concurrently.
	unsafe { std::env::set_var("EPISTLE_TEST_ESCAPED_VALUE", "s3cr3t\tk\\q\"x") };
	// A literal string takes the value as it is, tab, backslash and quote
	// included, and the parser shows the string escaped.
	let file = write_temp(
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
		 max_message_size = '${EPISTLE_TEST_ESCAPED_VALUE}'\n",
	);
	let error = Config::load(file.path()).expect_err("a string is not a size");
	// SAFETY: same uniquely-named variable as set above.
	unsafe { std::env::remove_var("EPISTLE_TEST_ESCAPED_VALUE") };
	let message = error.to_string();
	assert!(!message.contains("s3cr3t"), "{message}");
	assert!(!message.contains("k\\q"), "{message}");
}

#[test]
fn a_parse_error_after_a_substitution_says_the_position_counts_it() {
	// SAFETY: the variable name is unique to this test, so no other test
	// reads or writes it concurrently.
	unsafe { std::env::set_var("EPISTLE_TEST_POSITION_HOST", "mail.example.org") };
	let file = write_temp(
		"hostname = \"${EPISTLE_TEST_POSITION_HOST}\" x\ndata_dir = \"/var/lib/mail\"\n",
	);
	let error = Config::load(file.path()).expect_err("a word after a value");
	// SAFETY: same uniquely-named variable as set above.
	unsafe { std::env::remove_var("EPISTLE_TEST_POSITION_HOST") };
	let message = error.to_string();
	assert!(message.contains("substituted"), "{message}");
	assert!(!message.contains("mail.example.org"), "{message}");
}

#[test]
fn a_parse_error_keeps_the_parser_message() {
	let file = write_temp(
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\nnot_a_key = 1\n",
	);
	let error = Config::load(file.path()).expect_err("an unknown key is refused");
	assert!(error.to_string().contains("unknown field"), "{error}");
}

#[test]
fn rejects_undefined_environment_variable() {
	let file = write_temp(
		r#"
hostname = "${EPISTLE_DEFINITELY_UNSET_VAR_XYZ}"
data_dir = "/var/lib/mail"
"#,
	);
	assert!(matches!(
		Config::load(file.path()),
		Err(ConfigError::MissingEnv(_))
	));
}

/// A one-character value is replaced where the message quotes it and nowhere
/// else, so the `u` of `unknown` in the same message stays readable.
#[test]
fn a_short_substituted_value_is_replaced_only_where_it_is_quoted() {
	// SAFETY: the variable name is unique to this test, so no other test
	// reads or writes it concurrently.
	unsafe { std::env::set_var("EPISTLE_TEST_SHORT_VALUE", "u") };
	let file = write_temp(
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
		 [antispam]\nclamd_on_error = \"${EPISTLE_TEST_SHORT_VALUE}\"\n",
	);
	let error = Config::load(file.path()).expect_err("u is not a variant");
	// SAFETY: same uniquely-named variable as set above.
	unsafe { std::env::remove_var("EPISTLE_TEST_SHORT_VALUE") };
	let message = error.to_string();
	assert!(
		message.contains("`${EPISTLE_TEST_SHORT_VALUE}`"),
		"{message}"
	);
	assert!(message.contains("unknown variant"), "{message}");
	assert!(!message.contains("`u`"), "{message}");
}

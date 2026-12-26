//! Variables in tests (RFC 5229 section 3). A script that does not use the
//! variables extension keeps its test arguments literal, as before. In one that
//! does, a key that names a variable never set is unsure, so nothing is
//! discarded on it. Malformed tests of a stored script never discard.

use super::super::analysis::unsupported;
use super::super::interp::{Message, Outcome, evaluate};
use super::super::parser::parse;
use super::lexer::tokenize;

const MSG: &[u8] = b"From: alice@example.org\r\nSubject: Hello there\r\n\r\nplain\r\n";

fn run(script: &str) -> Outcome {
	let commands = parse(&tokenize(script).expect("lex")).expect("parse");
	evaluate(&commands, &Message::parse(MSG))
}

#[test]
fn a_test_without_the_variables_extension_keeps_its_key_literal() {
	// The key is the text `${word}`, which the subject does not hold.
	let outcome = run("if header :contains \"subject\" \"${word}\" { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
	// As in 0.19.0, the negation of that test discards.
	let outcome = run("if not header :contains \"subject\" \"${word}\" { discard; }");
	assert!(outcome.discarded);
}

#[test]
fn a_key_naming_a_variable_never_set_discards_nothing() {
	// Unset, the variable is "", which would match every subject: the run is
	// unsure instead.
	let outcome = run(
		"require [\"variables\"];\nif header :contains \"subject\" \"${missing}\" { discard; }",
	);
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_variable_set_to_empty_is_a_key_that_matches() {
	let outcome = run(
		"require [\"variables\"];\nset \"w\" \"\";\nif header :contains \"subject\" \"${w}\" { discard; }",
	);
	assert!(outcome.discarded);
}

#[test]
fn an_empty_key_written_as_empty_still_matches() {
	let outcome =
		run("require [\"variables\"];\nif header :contains \"subject\" \"\" { discard; }");
	assert!(outcome.discarded);
}

#[test]
fn a_dollar_brace_that_is_not_a_variable_name_is_a_literal_key() {
	let outcome = run(
		"require [\"variables\"];\nif header :contains \"subject\" \"${50% off}\" { discard; }",
	);
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_malformed_test_of_a_stored_script_never_discards() {
	for script in [
		"require [\"variables\"];\nset \"z\" \"Europe/Madrid\";\nif not date :zone \"${z}\" \"Date\" \"year\" \"2006\" { discard; }",
		"require [\"variables\", \"date\"];\nset :lower :upper \"x\" \"y\";\nif true { discard; }",
		"require [\"date\"];\nif not date :zone \"+2400\" \"Date\" \"year\" \"2006\" { discard; }",
		"require [\"date\"];\nif not date \"Subject\" [\"year\", \"month\"] \"2006\" { discard; }",
		"if not size :over 100 200 { discard; }",
	] {
		let outcome = run(script);
		assert!(!outcome.discarded, "{script}");
		assert!(outcome.keep, "{script}");
	}
}

#[test]
fn the_malformed_tests_are_refused_on_upload() {
	for script in [
		"require [\"variables\", \"date\"];\nset :lower :upper \"x\" \"y\";",
		"require [\"date\"];\nif not date :zone \"+2400\" \"Date\" \"year\" \"2006\" { discard; }",
		"require [\"date\"];\nif not date \"Subject\" [\"year\", \"month\"] \"2006\" { discard; }",
		"if not size :over 100 200 { discard; }",
	] {
		let commands = parse(&tokenize(script).expect("lex")).expect("parse");
		assert!(unsupported(&commands), "{script}");
	}
}

#[test]
fn a_vacation_text_without_the_extension_is_sent_as_written() {
	let outcome = run("vacation \"Hi ${name}\";");
	assert_eq!(
		outcome.vacation.as_ref().map(|v| v.reason.as_str()),
		Some("Hi ${name}")
	);
}

#[test]
fn a_vacation_text_with_the_extension_is_expanded() {
	let outcome = run(
		"require [\"variables\", \"vacation\"];\nset \"name\" \"Bob\";\nvacation \"Hi ${name}\";",
	);
	assert_eq!(
		outcome.vacation.as_ref().map(|v| v.reason.as_str()),
		Some("Hi Bob")
	);
}

#[test]
fn an_addflag_argument_without_the_extension_is_literal() {
	let outcome = run("require [\"imap4flags\"];\naddflag \"\\\\${f}\";");
	assert_eq!(outcome.flags, vec!["\\${f}".to_string()]);
}

#[test]
fn an_addflag_argument_with_the_extension_is_expanded() {
	let outcome =
		run("require [\"imap4flags\", \"variables\"];\nset \"f\" \"Seen\";\naddflag \"\\\\${f}\";");
	assert_eq!(outcome.flags, vec!["\\Seen".to_string()]);
}

#[test]
fn the_reason_folder_address_and_set_value_are_expanded_in_every_script() {
	// As in 0.19.0: an unset variable is "", so these come out without it.
	let outcome = run("reject \"no${x}\";");
	assert_eq!(outcome.reject.as_deref(), Some("no"));
	let outcome = run("if true { fileinto \"F${x}\"; }");
	assert_eq!(outcome.fileinto, vec!["F".to_string()]);
	let outcome = run("redirect \"r${x}@example.org\";");
	assert_eq!(outcome.redirects, vec!["r@example.org".to_string()]);
	let outcome =
		run("require [\"variables\", \"fileinto\"];\nset \"v\" \"a${x}b\";\nfileinto \"F${v}\";");
	assert_eq!(outcome.fileinto, vec!["Fab".to_string()]);
}

/// The run of a script with an unsure test: an unknown test, or a key a variable
/// never set left empty. The `else` branch is the one that runs.
fn unsure_else(action: &str) -> Vec<String> {
	vec![
		format!("if frobnicate \"x\" {{ keep; }} else {{ {action} }}"),
		format!(
			"require [\"variables\"];\nif header :is \"subject\" \"${{missing}}\" {{ keep; }} else {{ {action} }}"
		),
	]
}

#[test]
fn an_unsure_run_still_redirects_and_keeps_the_local_copy() {
	for script in unsure_else("redirect \"archive@external.example\";") {
		let outcome = run(&script);
		assert_eq!(
			outcome.redirects,
			vec!["archive@external.example".to_string()],
			"{script}"
		);
		assert!(outcome.keep, "the local copy is kept: {script}");
	}
}

#[test]
fn an_unsure_run_files_without_a_second_copy_in_inbox() {
	for script in unsure_else("fileinto \"Archive\";") {
		let outcome = run(&script);
		assert_eq!(outcome.fileinto, vec!["Archive".to_string()], "{script}");
		assert!(
			!outcome.keep,
			"the copy in Archive is the only one: {script}"
		);
	}
}

#[test]
fn an_unsure_run_still_answers() {
	for script in unsure_else("vacation \"Away\";") {
		let outcome = run(&script);
		assert_eq!(
			outcome.vacation.as_ref().map(|v| v.reason.as_str()),
			Some("Away"),
			"{script}"
		);
	}
}

#[test]
fn an_unsure_run_never_discards() {
	for script in unsure_else("discard;") {
		let outcome = run(&script);
		assert!(!outcome.discarded, "{script}");
		assert!(outcome.keep, "{script}");
	}
}

#[test]
fn an_unsure_run_never_rejects() {
	for script in unsure_else("reject \"no\";") {
		let outcome = run(&script);
		assert_eq!(outcome.reject, None, "{script}");
		assert!(outcome.keep, "{script}");
	}
}

//! What a run does with a script that names or tags something the
//! interpreter does not run, and with the names, tests and variables it does
//! run.

use super::super::analysis::unsupported;
use super::super::interp::{Message, Outcome, evaluate};
use super::super::parser::{parse, parse_checked};
use super::lexer::{Token, tokenize};

const MSG: &[u8] = b"From: alice@example.org\r\nTo: bob@example.net\r\nSubject: Hello there\r\n\r\nplain text here\r\n";

fn run(script: &str) -> Outcome {
	let tokens = tokenize(script).expect("lex");
	let commands = parse(&tokens).expect("parse");
	evaluate(&commands, &Message::parse(MSG))
}

#[test]
fn the_index_of_a_name_or_tag_the_interpreter_does_not_run_is_reported() {
	let tokens =
		tokenize("keep;\nif body :content \"text\" :contains \"x\" { discard; }").expect("lex");
	let (_, unsupported) = parse_checked(&tokens).expect("parses");
	let index = unsupported.expect(":content is not run");
	assert_eq!(tokens[index], Token::Tag("content".into()));

	let tokens = tokenize("if nosuchtest { keep; }").expect("lex");
	let (_, unsupported) = parse_checked(&tokens).expect("parses");
	let index = unsupported.expect("nosuchtest is not run");
	assert_eq!(tokens[index], Token::Identifier("nosuchtest".into()));

	let tokens = tokenize("if header :contains \"subject\" \"x\" { discard; }").expect("lex");
	let (_, unsupported) = parse_checked(&tokens).expect("parses");
	assert_eq!(unsupported, None, "a script of what is run reports nothing");
}

#[test]
fn a_script_with_a_tag_it_does_not_run_does_not_discard_on_a_match() {
	// `:content "text"` names the content types of the body (RFC 5173), which
	// the interpreter does not read. The body holds the key, so the test matches,
	// and the script, being unsupported, keeps the message instead of discarding it.
	let tokens =
		tokenize("require [\"body\"]; if body :content \"text\" :contains \"viagra\" { discard; }")
			.expect("lex");
	let commands = parse(&tokens).expect("parse");
	let outcome = evaluate(
		&commands,
		&Message::parse(b"Subject: x\r\n\r\nviagra here\r\n"),
	);
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_flag_list_is_not_the_folder_of_fileinto() {
	// `:flags "Important"` is the flag list (RFC 5232), so the folder is "Archive".
	let outcome =
		run("require [\"fileinto\", \"imap4flags\"]; fileinto :flags \"Important\" \"Archive\";");
	assert_eq!(outcome.fileinto, vec!["Archive".to_string()]);
}

#[test]
fn a_stored_script_with_an_unknown_test_never_discards() {
	let outcome = run("if not nosuchtest { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_stored_script_with_an_unknown_action_never_discards() {
	let outcome = run("nosuchaction; if true { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_script_of_what_is_run_still_discards() {
	let outcome = run("if not header :contains \"subject\" \"nomatch\" { discard; }");
	assert!(outcome.discarded);
}

#[test]
fn a_capitalised_test_name_is_the_test() {
	// "Header" is "header" (RFC 5228 section 2.1): the subject holds "hello", so
	// the test is true and the folder is filed.
	let outcome = run("if Header :contains \"subject\" \"hello\" { fileinto \"Yes\"; }");
	assert_eq!(outcome.fileinto, vec!["Yes".to_string()]);
}

#[test]
fn a_stored_script_with_an_unknown_comparator_never_discards() {
	// The comparator is not one the interpreter runs, so the test is unsure: the
	// subject differs from the key only in case, which the casemap default would
	// match.
	let outcome =
		run("if header :comparator \"i;foo\" :is \"subject\" \"hello there\" { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_test_given_fewer_arguments_than_it_reads_never_discards() {
	// `string` and `header` need a names group and a key list: with one group
	// the test is false, and `not` would discard every message.
	for script in [
		"if not string \"x\" { discard; }",
		"if not header :contains \"subject\" { discard; }",
	] {
		let outcome = run(script);
		assert!(!outcome.discarded, "{script}");
	}
}

#[test]
fn string_is_run_and_its_negation_does_not_discard_a_match() {
	let outcome = run(
		"require [\"variables\"]; set \"a\" \"x\"; if not string :is \"${a}\" \"x\" { discard; }",
	);
	assert!(!outcome.discarded);
	let outcome =
		run("require [\"variables\"]; set \"a\" \"x\"; if string :is \"${a}\" \"x\" { discard; }");
	assert!(outcome.discarded);
}

#[test]
fn hasflag_is_run_and_its_negation_does_not_discard_a_flagged_message() {
	let outcome = run(
		"require [\"imap4flags\"]; addflag \"\\\\Flagged\"; if not hasflag \"\\\\Flagged\" { discard; }",
	);
	assert!(!outcome.discarded);
	let outcome = run(
		"require [\"imap4flags\"]; addflag \"\\\\Flagged\"; if hasflag \"\\\\Flagged\" { discard; }",
	);
	assert!(outcome.discarded);
}

#[test]
fn variables_expand_in_test_keys_and_header_names() {
	let outcome = run(
		"require [\"variables\"]; set \"k\" \"Hello\"; if header :contains \"subject\" \"${k}\" { fileinto \"X\"; }",
	);
	assert_eq!(outcome.fileinto, vec!["X".to_string()]);
	let outcome = run(
		"require [\"variables\"]; set \"n\" \"subject\"; if header :contains \"${n}\" \"hello\" { fileinto \"Y\"; }",
	);
	assert_eq!(outcome.fileinto, vec!["Y".to_string()]);
}

#[test]
fn variables_expand_in_the_arguments_of_vacation() {
	let outcome = run(
		"require [\"variables\", \"vacation\"]; set \"who\" \"Me\"; vacation :from \"${who}\" \"away\";",
	);
	assert_eq!(
		outcome.vacation.and_then(|v| v.from),
		Some("Me".to_string())
	);
}

#[test]
fn variable_names_are_compared_without_letter_case() {
	let outcome = run("require [\"variables\"]; set \"Box\" \"Work\"; fileinto \"${box}\";");
	assert_eq!(outcome.fileinto, vec!["Work".to_string()]);
}

#[test]
fn a_setflag_with_two_flag_lists_is_unsupported_and_never_discards() {
	let outcome = run(
		"require [\"imap4flags\"];\nsetflag \"\\\\Seen\" \"\\\\Flagged\";\nif true { discard; }\n",
	);
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn an_unknown_test_nested_in_allof_makes_the_script_unsupported() {
	let outcome = run("if allof(true, nosuchtest) { discard; }\n");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_fileinto_flag_list_is_run_and_the_script_after_it_discards() {
	// `:flags` is an argument of fileinto (RFC 5232 section 5), so the script runs
	// in full: the discard after the fileinto decides the message.
	let outcome = run(
		"require [\"fileinto\", \"imap4flags\"];\nfileinto :flags \"Important\" \"Archive\";\nif true { discard; }\n",
	);
	assert!(outcome.discarded);
	assert_eq!(outcome.fileinto, vec!["Archive".to_string()]);
}

#[test]
fn a_fileinto_flag_list_gives_the_copy_its_own_flags_and_leaves_the_inbox() {
	let outcome = run(
		"require [\"fileinto\", \"imap4flags\"];\nfileinto :flags \"Important\" \"Archive\";\n",
	);
	assert!(
		!outcome.keep,
		"the copy in Archive takes the message out of INBOX"
	);
	assert_eq!(outcome.fileinto, vec!["Archive".to_string()]);
	assert_eq!(
		outcome.fileinto_flags.get("Archive"),
		Some(&vec!["Important".to_string()])
	);
	assert!(
		outcome.flags.is_empty(),
		"the run's own flags are not changed"
	);
}

#[test]
fn a_supported_fileinto_takes_the_message_out_of_inbox() {
	let outcome = run("require [\"fileinto\"]; fileinto \"Archive\";");
	assert!(!outcome.keep);
	assert_eq!(outcome.fileinto, vec!["Archive".to_string()]);
}

#[test]
fn a_date_with_two_arguments_never_discards() {
	// The date part is missing, so the test cannot be evaluated: a stored script
	// keeps the message, and the negation does not discard every message.
	let outcome = run("if not date \"Subject\" \"year\" { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_date_whose_header_name_is_a_list_never_discards() {
	// RFC 5260 takes one header name: the list would read "Date" as the date part.
	let outcome = run("if not date [\"Subject\", \"Date\"] \"year\" \"2020\" { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_currentdate_without_its_key_list_never_discards() {
	let outcome = run("if not currentdate \"year\" { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_size_without_its_number_or_direction_never_discards() {
	for script in [
		"if not size :over { discard; }",
		"if not size \"100\" :over { discard; }",
		"if not size :over 100 :under 200 { discard; }",
	] {
		let outcome = run(script);
		assert!(!outcome.discarded, "{script}");
		assert!(outcome.keep, "{script}");
	}
}

#[test]
fn a_body_without_a_key_list_never_discards() {
	let outcome = run("if not body { discard; }");
	assert!(!outcome.discarded);
	assert!(outcome.keep);
}

#[test]
fn a_size_test_of_the_right_form_still_discards() {
	let outcome = run("if not size :over 100 { discard; }");
	assert!(outcome.discarded, "the message is not over 100 bytes");
}

/// Every test the interpreter runs, with a malformed form of it: fewer
/// arguments than it reads, none, a wrong type, or a constant date-part. Each
/// form either does not parse or is refused by the upload check, and a stored
/// script never discards on it, written plainly or under `not`.
/// Columns: test, the form, the test as written.
const MALFORMED: &[(&str, &str, &str)] = &[
	("true", "takes no argument; given one", "true \"x\""),
	("false", "takes no argument; given one", "false \"x\""),
	("not", "takes one test; given none", "not"),
	("not", "takes one test; given two", "not (true, false)"),
	("allof", "takes tests; given none", "allof()"),
	("anyof", "takes tests; given none", "anyof()"),
	("exists", "takes header names; given none", "exists"),
	("exists", "takes header names; given a number", "exists 5"),
	(
		"header",
		"takes names and keys; given names only",
		"header :contains \"subject\"",
	),
	("header", "takes names and keys; given none", "header"),
	(
		"address",
		"takes names and keys; given names only",
		"address \"from\"",
	),
	(
		"envelope",
		"takes parts and keys; given parts only",
		"envelope \"from\"",
	),
	(
		"string",
		"takes sources and keys; given sources only",
		"string \"x\"",
	),
	("body", "takes keys; given none", "body"),
	("body", "takes keys; given a number", "body 5"),
	(
		"size",
		"takes a number and :over or :under; given none",
		"size :over",
	),
	(
		"size",
		"takes a number; given a string",
		"size :over \"100\"",
	),
	(
		"size",
		"takes one direction; given both",
		"size :over 100 :under 200",
	),
	(
		"date",
		"takes header, part and keys; given two",
		"date \"Subject\" \"year\"",
	),
	(
		"date",
		"takes one header name; given a list",
		"date [\"Subject\", \"Date\"] \"year\" \"2020\"",
	),
	(
		"date",
		"constant part RFC 5260 does not list",
		"date \"Subject\" \"bogus\" \"2020\"",
	),
	(
		"date",
		"takes an offset for :zone; given a zone name",
		"date :zone \"Europe/Madrid\" \"Subject\" \"year\" \"2020\"",
	),
	(
		"date",
		"takes an offset for :zone; given no value",
		"date :zone \"Subject\" \"year\" \"2020\"",
	),
	(
		"currentdate",
		"takes :zone or :originalzone, not both",
		"currentdate :zone \"+0000\" :originalzone \"year\" \"2020\"",
	),
	("date", "takes header, part and keys; given none", "date"),
	(
		"currentdate",
		"takes part and keys; given the part only",
		"currentdate \"year\"",
	),
	(
		"currentdate",
		"constant part RFC 5260 does not list",
		"currentdate \"bogus\" \"2020\"",
	),
	(
		"currentdate",
		"takes part and keys; given none",
		"currentdate",
	),
	(
		"mailboxexists",
		"takes mailbox names; given none",
		"mailboxexists",
	),
	(
		"mailboxexists",
		"takes mailbox names; given a number",
		"mailboxexists 5",
	),
	("hasflag", "takes one flag list; given none", "hasflag"),
	(
		"hasflag",
		"takes one flag list; given two",
		"hasflag \"\\\\Seen\" \"\\\\Flagged\"",
	),
	(
		"hasflag",
		"takes one flag list; given a number",
		"hasflag 5",
	),
];

#[test]
fn a_malformed_form_of_every_test_is_refused_and_never_discards() {
	for (name, form, test) in MALFORMED {
		for script in [
			format!("if {test} {{ discard; }}"),
			format!("if not {test} {{ discard; }}"),
		] {
			let tokens = tokenize(&script).expect("lex");
			// A form that does not parse cannot be saved at all.
			let Ok(commands) = parse(&tokens) else {
				continue;
			};
			assert!(unsupported(&commands), "{name} ({form}) is run: {script}");
			let outcome = evaluate(&commands, &Message::parse(MSG));
			assert!(!outcome.discarded, "{name} ({form}) discards: {script}");
		}
	}
}

#[test]
fn a_date_part_from_a_variable_unknown_at_run_time_never_discards() {
	// The part is not known until the script runs: an unknown one makes the run
	// unsure, so `not` does not turn the false answer into a discard. A known
	// part still answers, and the current year is not 1999.
	for script in [
		"require [\"variables\"]; set \"p\" \"bogus\"; if not date \"Subject\" \"${p}\" \"x\" { discard; }",
		"require [\"variables\"]; set \"p\" \"bogus\"; if not currentdate \"${p}\" \"2020\" { discard; }",
	] {
		let outcome = run(script);
		assert!(!outcome.discarded, "{script}");
		assert!(outcome.keep, "{script}");
	}
	let outcome = run(
		"require [\"variables\"]; set \"p\" \"year\"; if not currentdate \"${p}\" \"1999\" { discard; }",
	);
	assert!(outcome.discarded, "a known part still answers");
}

#[test]
fn a_zone_argument_shifts_the_date_a_script_tests() {
	// 23:30 at -0800 on Tuesday is the Wednesday in UTC: the day of the test is
	// the day the header was written in, unless `:zone` names another zone.
	let message = Message::parse(b"Date: Tue, 19 Dec 2006 23:30:00 -0800\r\n\r\nx\r\n");
	for (script, discards) in [
		("if date \"Date\" \"day\" \"19\" { discard; }", true),
		(
			"if date :zone \"+0000\" \"Date\" \"day\" \"20\" { discard; }",
			true,
		),
		(
			"if date :zone \"+0000\" \"Date\" \"day\" \"19\" { discard; }",
			false,
		),
		("if date \"Date\" \"julian\" \"54088\" { discard; }", true),
		("if date \"Date\" \"weekday\" \"2\" { discard; }", true),
	] {
		let commands = parse(&tokenize(script).expect("lex")).expect("parse");
		assert_eq!(
			evaluate(&commands, &message).discarded,
			discards,
			"{script}"
		);
	}
}

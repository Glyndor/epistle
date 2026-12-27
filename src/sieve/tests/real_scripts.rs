//! Scripts the mail clients and servers that announce these extensions write,
//! run on a fixed message and clock. A script the upload check accepts runs as
//! it did before (0.19.0), and so does one with a test it does not run, except
//! that the test never discards or rejects.

use super::super::analysis::unsupported;
use super::super::interp::{Message, evaluate};
use super::super::parser::parse;
use super::lexer::tokenize;

/// Sent Tue 19 Dec 2006 23:30 at -0800, which is Wed 20 Dec 07:30 UTC.
const MSG: &[u8] = b"From: alice@example.org\r\nTo: bob@example.net\r\nSubject: Hello there\r\nDate: Tue, 19 Dec 2006 23:30:00 -0800\r\n\r\nplain text here\r\n";
/// 2006-12-19 13:45:09 UTC, a Tuesday.
const NOW: u64 = 1_166_535_909;

struct Case {
	name: &'static str,
	script: &'static str,
	discarded: bool,
	keep: bool,
	fileinto: &'static [&'static str],
	redirects: &'static [&'static str],
	reason: Option<&'static str>,
}

const CASES: &[Case] = &[
	// Roundcube and Dovecot: vacation with :days, :subject, :from, :handle.
	Case {
		name: "roundcube_vacation",
		script: "require [\"vacation\"];\nvacation :days 1 :subject \"Out of office\" :from \"bob@example.net\" \"I am away until Monday.\";",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &[],
		reason: Some("I am away until Monday."),
	},
	Case {
		name: "thunderbird_vacation_addresses",
		script: "require [\"vacation\"];\nvacation :days 2 :addresses [\"bob@example.net\", \"bob@example.org\"] :subject \"Away\" \"Back soon.\";",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &[],
		reason: Some("Back soon."),
	},
	Case {
		name: "dovecot_vacation_handle",
		script: "require [\"vacation\"];\nvacation :handle \"ph-1\" :days 1 \"Gone fishing.\";",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &[],
		reason: Some("Gone fishing."),
	},
	// fileinto :create, :copy, and the flags of the imap4flags extension.
	Case {
		name: "thunderbird_fileinto_create",
		script: "require [\"fileinto\", \"mailbox\"];\nif header :contains \"subject\" \"Hello\" {\n\tfileinto :create \"Greetings\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Greetings"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "fileinto_copy_keeps_the_inbox_copy",
		script: "require [\"fileinto\", \"copy\"];\nfileinto :copy \"Archive\";",
		discarded: false,
		keep: true,
		fileinto: &["Archive"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "addflag_setflag_then_fileinto",
		script: "require [\"imap4flags\", \"fileinto\"];\naddflag \"\\\\Flagged\";\nsetflag \"\\\\Seen\";\nfileinto \"Work\";",
		discarded: false,
		keep: false,
		fileinto: &["Work"],
		redirects: &[],
		reason: None,
	},
	// envelope :detail (subaddress), date :zone, currentdate ranges and weekdays.
	Case {
		name: "envelope_detail",
		script: "require [\"envelope\", \"subaddress\", \"fileinto\"];\nif envelope :detail \"to\" \"news\" {\n\tfileinto \"News\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["News"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "date_with_zone",
		script: "require [\"date\", \"fileinto\"];\nif date :zone \"+0000\" \"Date\" \"day\" \"20\" {\n\tfileinto \"Late\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Late"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "currentdate_range",
		script: "require [\"date\", \"relational\", \"fileinto\"];\nif currentdate :value \"ge\" \"year\" \"2000\" {\n\tfileinto \"Recent\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Recent"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "currentdate_weekday",
		script: "require [\"date\", \"relational\", \"fileinto\"];\nif currentdate :value \"eq\" \"weekday\" \"2\" {\n\tfileinto \"Tuesday\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Tuesday"],
		redirects: &[],
		reason: None,
	},
	// variables with the set modifiers.
	Case {
		name: "variables_lower",
		script: "require [\"variables\", \"fileinto\"];\nset :lower \"who\" \"ALICE\";\nif string :is \"${who}\" \"alice\" {\n\tfileinto \"Lower\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Lower"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "variables_upperfirst_lower",
		script: "require [\"variables\", \"fileinto\"];\nset :upperfirst :lower \"w\" \"hELLO wORLD\";\nif string :is \"${w}\" \"Hello world\" {\n\tfileinto \"Cased\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Cased"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "variables_length",
		script: "require [\"variables\", \"fileinto\"];\nset :length \"n\" \"abcd\";\nif string :is \"${n}\" \"4\" {\n\tfileinto \"Len\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Len"],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "variables_quotewildcard",
		script: "require [\"variables\", \"fileinto\"];\nset :quotewildcard \"q\" \"a*b\";\nif string :is \"${q}\" \"a\\\\*b\" {\n\tfileinto \"Wild\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Wild"],
		redirects: &[],
		reason: None,
	},
	// keep :flags: the kept copy has its own flags, the message stays.
	Case {
		name: "keep_with_flags",
		script: "require [\"imap4flags\"];\nkeep :flags \"\\\\Seen\";",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &[],
		reason: None,
	},
	// An action tag the interpreter does not read is ignored, as in 0.19.0.
	Case {
		name: "unknown_action_tag_is_ignored_and_the_run_is_not_unsure",
		script: "require [\"fileinto\"];\nfileinto :bogus \"Work\";\nif true {\n\tdiscard;\n}",
		discarded: true,
		keep: false,
		fileinto: &["Work"],
		redirects: &[],
		reason: None,
	},
	// A malformed test never discards or rejects; forwards, answers and files
	// run as they did before the upload check refused it.
	Case {
		name: "after_a_malformed_test_discard_is_kept",
		script: "if body :content \"text\" :contains \"text\" {\n\tdiscard;\n}",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &[],
		reason: None,
	},
	Case {
		name: "after_a_malformed_test_redirect_still_forwards",
		script: "if body :content \"text\" :contains \"text\" {\n\tredirect \"carol@example.net\";\n}",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &["carol@example.net"],
		reason: None,
	},
	Case {
		name: "after_a_malformed_test_vacation_still_answers",
		script: "if body :content \"text\" :contains \"text\" {\n\tvacation \"Away\";\n}",
		discarded: false,
		keep: true,
		fileinto: &[],
		redirects: &[],
		reason: Some("Away"),
	},
	Case {
		name: "after_a_malformed_test_fileinto_still_files",
		script: "if body :content \"text\" :contains \"text\" {\n\tfileinto \"Work\";\n}",
		discarded: false,
		keep: false,
		fileinto: &["Work"],
		redirects: &[],
		reason: None,
	},
];

#[test]
fn the_scripts_of_the_clients_run_as_they_did() {
	let message = Message::parse(MSG)
		.with_envelope(
			"alice@example.org",
			vec!["bob+news@example.net".to_string()],
		)
		.with_now(NOW);
	for case in CASES {
		let tokens = tokenize(case.script).expect("lex");
		let commands = parse(&tokens).expect("parse");
		if case.name.starts_with("unknown_action_tag") {
			assert!(unsupported(&commands), "{}: refused on upload", case.name);
		} else if !case.name.starts_with("after_a_malformed_test") {
			assert!(
				!unsupported(&commands),
				"the upload check refuses {}",
				case.name
			);
		}
		let outcome = evaluate(&commands, &message);
		assert_eq!(
			outcome.discarded, case.discarded,
			"{}: discarded",
			case.name
		);
		assert_eq!(outcome.keep, case.keep, "{}: keep", case.name);
		assert_eq!(outcome.fileinto, case.fileinto, "{}: fileinto", case.name);
		assert_eq!(outcome.redirects, case.redirects, "{}: redirect", case.name);
		assert_eq!(
			outcome.vacation.as_ref().map(|v| v.reason.as_str()),
			case.reason,
			"{}: vacation",
			case.name
		);
	}
}

#[test]
fn keep_flags_are_the_kept_copys_own() {
	let commands =
		parse(&tokenize("require [\"imap4flags\"];\nkeep :flags \"\\\\Seen\";").expect("lex"))
			.expect("parse");
	let outcome = evaluate(&commands, &Message::parse(MSG));
	assert_eq!(outcome.keep_flags, Some(vec!["\\Seen".to_string()]));
	assert!(outcome.flags.is_empty());
}

#[test]
fn an_unknown_action_tag_is_refused_on_upload_and_named() {
	let commands =
		parse(&tokenize("require [\"fileinto\"];\nfileinto :bogus \"Work\";").expect("lex"))
			.expect("parse");
	assert!(unsupported(&commands));
	assert_eq!(
		super::super::analysis::ignored_action_tags(&commands),
		vec!["bogus".to_string()]
	);
}

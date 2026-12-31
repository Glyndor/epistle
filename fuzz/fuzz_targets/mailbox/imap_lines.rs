#![no_main]

//! An IMAP session fed the input as a sequence of lines, against a data
//! directory of its own. Where `imap_session` builds well-formed commands,
//! this one mutates whole conversations, so it reaches what a generator does
//! not spell. After every line:
//!
//! - the line is answered at most once: one tagged completion, well framed;
//! - the session waits for one thing at most (a literal, a SASL response or
//!   `DONE`), and waits for `DONE` only when signed in;
//! - only an `OK` signs the session in, never before a password was offered,
//!   and a signed-in session stays signed in;
//! - a literal the session asks for stays within the bound of its command:
//!   APPENDLIMIT for APPEND and REPLACE, the command literal bound for the rest.

#[path = "../shared/accounts.rs"]
mod accounts;
#[allow(dead_code)]
#[path = "imap_session/fixture.rs"]
mod fixture;
#[path = "../shared/lines.rs"]
mod lines;
#[allow(dead_code)]
#[path = "imap_session/reply.rs"]
mod reply;

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use epistle::imap::command::MAX_COMMAND_LITERAL;
use epistle::imap::session::{Output, Session};
use fixture::DataDir;

/// APPENDLIMIT for the run: small, so a literal stays small.
const APPEND_LIMIT: usize = 4096;

/// The lines that complete a command, checked for framing: how many there are,
/// and whether one of them is an `OK`.
fn completions(output: &Output) -> (usize, bool) {
	let lines = reply::lines(&output.bytes);
	let tagged: Vec<&String> = lines
		.iter()
		.filter(|line| !line.starts_with('*') && !line.starts_with('+'))
		.collect();
	let ok = tagged
		.iter()
		.any(|line| line.split(' ').nth(1) == Some("OK"));
	(tagged.len(), ok)
}

/// Whether `line` is an APPEND or a REPLACE, the commands whose literal
/// APPENDLIMIT bounds.
fn appends(line: &str) -> bool {
	let mut words = line.split(' ').skip(1);
	let mut verb = words.next();
	if verb.is_some_and(|word| word.eq_ignore_ascii_case("UID")) {
		verb = words.next();
	}
	verb.is_some_and(|word| {
		word.eq_ignore_ascii_case("APPEND") || word.eq_ignore_ascii_case("REPLACE")
	})
}

fn run(data: &[u8]) {
	let accounts = accounts::accounts();
	let dir = DataDir::new();
	fixture::seed(&mut Unstructured::new(&[]), &dir.0, &accounts);
	let mut session = Session::new(
		"mail.example.org",
		dir.0.clone(),
		accounts::directory(&accounts),
	)
	.with_append_limit(APPEND_LIMIT);
	reply::lines(&session.greeting().bytes);
	let mut literal: Option<usize> = None;
	let mut sasl = false;
	let mut idle = false;
	let mut offered = false;
	let mut signed_in = false;
	// Whether the command in progress is an APPEND or a REPLACE, and whether
	// the next line is the rest of that command instead of a new one.
	let mut appending = false;
	let mut continuing = false;
	for raw in lines::cut(data) {
		let output = if let Some(size) = literal.take() {
			let mut bytes = lines::bare(raw);
			bytes.resize(size, b'x');
			// Any other command goes on in the line after its literal.
			continuing = !appending;
			session.literal_done(&bytes)
		} else if idle {
			session.idle_done()
		} else if sasl {
			session.auth_response(&lines::expand(raw, &accounts, &mut offered))
		} else if std::str::from_utf8(raw).is_ok() {
			let line = lines::expand(raw, &accounts, &mut offered);
			if !continuing {
				appending = appends(&line);
			}
			continuing = false;
			session.command_line(&line)
		} else {
			continuing = false;
			session.non_utf8_line()
		};
		let (answers, ok) = completions(&output);
		assert!(answers <= 1, "one line was answered {answers} times");
		let waits = usize::from(output.collect_literal.is_some())
			+ usize::from(output.collect_auth)
			+ usize::from(output.idle);
		assert!(waits <= 1, "the session waits for two things at once");

		let now = session.is_authenticated();
		assert!(!signed_in || now, "the session signed itself out");
		if now && !signed_in {
			assert!(ok, "signed in without an accepted sign-in");
			assert!(offered, "signed in before a password was offered");
		}
		assert!(!output.idle || now, "IDLE before sign-in");
		signed_in = now;

		if let Some(size) = output.collect_literal {
			let (bound, over) = if appending {
				(APPEND_LIMIT, "a literal over APPENDLIMIT was accepted")
			} else {
				(
					MAX_COMMAND_LITERAL,
					"an oversized command literal was accepted",
				)
			};
			assert!(size <= bound, "{over}");
		}
		literal = output.collect_literal;
		sasl = output.collect_auth;
		idle = output.idle;
		if output.close {
			break;
		}
	}
}

fuzz_target!(|data: &[u8]| run(data));

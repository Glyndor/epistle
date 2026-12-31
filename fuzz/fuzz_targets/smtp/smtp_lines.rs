#![no_main]

//! An SMTP session fed the input as a sequence of lines. Where `smtp_session`
//! builds well-formed commands, this one mutates whole conversations, so it
//! reaches what a generator does not spell. After every line:
//!
//! - the line is answered at most once, by one well-framed reply;
//! - a transaction is open only after a greeting, and data is collected only
//!   inside a transaction;
//! - only a `235` signs the session in, never before a password was offered,
//!   and a signed-in session stays the same account.

#[path = "../shared/accounts.rs"]
mod accounts;
#[path = "../shared/lines.rs"]
mod lines;

use libfuzzer_sys::fuzz_target;

use epistle::smtp::session::{Action, Reply, Session};

/// The message size limit of the run: small, so the oversize path is reachable.
const MAX_SIZE: usize = 4096;

/// What the session reads the next line as.
enum Next {
	Command,
	Data,
	Auth,
	Chunk { size: usize, last: bool },
	Discard,
}

/// One status code, `-` on every line but the last: a second final line would
/// be a second answer.
fn check_reply(reply: &Reply) -> u16 {
	let wire = reply.to_string();
	let code = reply.code();
	assert!((200..600).contains(&code), "reply code out of range");
	assert!(wire.ends_with("\r\n"), "reply without CRLF");
	let lines: Vec<&str> = wire.split_inclusive("\r\n").collect();
	for (i, line) in lines.iter().enumerate() {
		let body = &line[..line.len() - 2];
		assert!(!body.contains(['\r', '\n']), "CR or LF inside a reply line");
		let separator = if i + 1 == lines.len() { ' ' } else { '-' };
		assert!(
			body.starts_with(&format!("{code}{separator}")),
			"reply line out of form"
		);
	}
	code
}

fn run(data: &[u8]) {
	let accounts = accounts::accounts();
	let mut session = Session::new("mx.example.org")
		.with_directory(accounts::directory(&accounts))
		.with_max_message_size(MAX_SIZE)
		.with_max_recipients(4)
		.with_tls_active();
	check_reply(&session.greeting());
	let mut next = Next::Command;
	let mut offered = false;
	let mut signed_in: Option<String> = None;
	for raw in lines::cut(data) {
		let action = match std::mem::replace(&mut next, Next::Command) {
			Next::Command => session.command_line(&lines::expand(raw, &accounts, &mut offered)),
			Next::Auth => session.auth_line(&lines::expand(raw, &accounts, &mut offered)),
			Next::Data => {
				let line = lines::bare(raw);
				let Some(action) = session.data_line(&line) else {
					next = Next::Data;
					continue;
				};
				assert_eq!(line, b".", "DATA ended before the lone dot");
				action
			}
			Next::Chunk { size, last } => {
				let mut bytes = lines::bare(raw);
				bytes.extend_from_slice(b"\r\n");
				bytes.resize(size.min(2 * MAX_SIZE), b'x');
				session.bdat_chunk(&bytes, last)
			}
			// The bytes of a refused chunk are read and thrown away.
			Next::Discard => continue,
		};
		let code = match &action {
			Action::Continue(reply)
			| Action::CollectData(reply)
			| Action::Deliver(reply, _)
			| Action::UpgradeTls(reply)
			| Action::CollectAuthResponse(reply)
			| Action::Close(reply)
			| Action::DiscardChunk { reply, .. } => Some(check_reply(reply)),
			Action::CollectChunk { .. } => None,
		};
		assert!(
			!session.in_transaction() || session.helo_domain().is_some(),
			"a transaction without a greeting"
		);
		let now = session.authenticated().map(str::to_string);
		match (&signed_in, &now) {
			(Some(before), _) => assert_eq!(
				now.as_ref(),
				Some(before),
				"the session changed who it is signed in as"
			),
			(None, Some(name)) => {
				assert_eq!(code, Some(235), "signed in without an accepted sign-in");
				assert!(offered, "signed in before a password was offered");
				assert!(
					accounts::NAMES.contains(&name.as_str()),
					"signed in as nobody the directory holds"
				);
			}
			(None, None) => {
				assert_ne!(code, Some(235), "a sign-in accepted and not held");
			}
		}
		signed_in = now;
		match action {
			Action::Close(_) => break,
			Action::UpgradeTls(_) => session.tls_started(),
			Action::CollectData(_) => {
				assert!(session.in_transaction(), "data outside a transaction");
				next = Next::Data;
			}
			Action::CollectAuthResponse(_) => next = Next::Auth,
			Action::CollectChunk { size, last } => next = Next::Chunk { size, last },
			Action::DiscardChunk { .. } => next = Next::Discard,
			Action::Continue(_) | Action::Deliver(..) => {}
		}
	}
}

fuzz_target!(|data: &[u8]| run(data));

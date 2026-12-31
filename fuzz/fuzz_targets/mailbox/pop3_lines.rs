#![no_main]

//! A POP3 session fed the input as a sequence of lines, signing in against the
//! directory of the two accounts. Where `pop3_session` builds commands and
//! holds each reply against a model of the mailbox, this one mutates whole
//! conversations through the real password check. After every line:
//!
//! - the line is answered once, with one status line;
//! - the session is in one state: signed in, or not and then possibly waiting
//!   for a password;
//! - only a `+OK` signs the session in, never before a password was offered,
//!   and a signed-in session stays signed in.

#[path = "../shared/accounts.rs"]
mod accounts;
#[path = "../shared/lines.rs"]
mod lines;

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;

use epistle::pop3::session::{Backend, Response, Session};
use epistle::smtp::directory::Directory;

/// One message per account, which is what the listing commands need.
const MESSAGE: &[u8] = b"Subject: seed\r\n\r\nbody\r\n.\r\n";

struct Store(Arc<Directory>);

impl Backend for Store {
	fn verify(&self, user: &str, pass: &str, _peer: Option<std::net::IpAddr>) -> Option<String> {
		lines::verify_pop3(&self.0, user, pass)
	}

	fn list(&self, account: &str) -> Vec<(String, usize)> {
		vec![(format!("{account}-0"), MESSAGE.len())]
	}

	fn fetch(&self, _account: &str, _uid: &str) -> Option<Vec<u8>> {
		Some(MESSAGE.to_vec())
	}

	fn remove(&self, _account: &str, _uids: &[String]) -> std::io::Result<()> {
		Ok(())
	}
}

/// One status line, followed by a dot-terminated body only when there is one.
fn check_framing(response: &Response) {
	let wire = response.encode();
	assert!(wire.ends_with(b"\r\n"), "reply does not end in CRLF");
	let first = wire.windows(2).position(|pair| pair == b"\r\n");
	match response {
		Response::Multiline { .. } => {
			assert!(wire.starts_with(b"+OK "), "multiline reply without +OK");
			assert!(wire.ends_with(b"\r\n.\r\n"), "body not dot-terminated");
		}
		_ => assert_eq!(
			first.map(|at| at + 2),
			Some(wire.len()),
			"a line was answered with more than one status line"
		),
	}
}

fn run(data: &[u8]) {
	let accounts = accounts::accounts();
	let mut session = Session::new(Store(accounts::directory(&accounts)));
	check_framing(&session.greeting());
	let mut offered = false;
	let mut signed_in = false;
	for raw in lines::cut(data) {
		let response = session.handle_line(&lines::expand(raw, &accounts, &mut offered));
		check_framing(&response);
		let now = session.is_authenticated();
		assert!(
			!(now && session.sign_in_pending()),
			"signed in and waiting for a password"
		);
		assert!(!signed_in || now, "the session signed itself out");
		if now && !signed_in {
			assert!(
				matches!(response, Response::Ok(_)),
				"signed in without an accepted sign-in"
			);
			assert!(offered, "signed in before a password was offered");
		}
		signed_in = now;
		if response.is_final() {
			break;
		}
	}
}

fuzz_target!(|data: &[u8]| run(data));

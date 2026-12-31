//! What the line-sequence targets share. The input is a sequence of lines cut
//! by a newline, as a client sends them, and a seed stays a readable
//! conversation. Two spellings stand for what a seed cannot hold as text:
//!
//! - `$A` and `$B` become the password of the first and of the second account,
//!   which are drawn by the process;
//! - `{{text}}` becomes the base64 of the text, where `|` stands for the NUL
//!   byte a SASL message separates its fields with.

#![allow(dead_code)]

use epistle::config::Protocol;
use epistle::smtp::directory::Directory;

use crate::accounts::{Account, base64};

/// How many lines one run reads.
const MAX_LINES: usize = 200;
/// The byte that cuts the input into lines.
const SEPARATOR: u8 = b'\n';

/// The lines of the input.
pub fn cut(data: &[u8]) -> impl Iterator<Item = &[u8]> {
	data.split(|byte| *byte == SEPARATOR).take(MAX_LINES)
}

/// The bytes of a line without any CR, which the framing of a connection does
/// not let through.
pub fn bare(line: &[u8]) -> Vec<u8> {
	line.iter().copied().filter(|byte| *byte != b'\r').collect()
}

/// A command line as the session gets it, with both spellings replaced.
/// `offered` is set once a password has been put in a line: a session cannot
/// be signed in before that.
pub fn expand(line: &[u8], accounts: &[Account], offered: &mut bool) -> String {
	let mut text = String::from_utf8_lossy(&bare(line)).into_owned();
	for (marker, account) in ["$A", "$B"].iter().zip(accounts) {
		if text.contains(marker) {
			*offered = true;
			text = text.replace(marker, &account.secret);
		}
	}
	if let Some((head, rest)) = text.split_once("{{")
		&& let Some((inner, tail)) = rest.split_once("}}")
	{
		let encoded = base64(inner.replace('|', "\0").as_bytes());
		return format!("{head}{encoded}{tail}");
	}
	text
}

/// Check a POP3 password against the directory of the run.
pub fn verify_pop3(directory: &Directory, user: &str, password: &str) -> Option<String> {
	directory.authenticate(user, password, Protocol::Pop3s)
}

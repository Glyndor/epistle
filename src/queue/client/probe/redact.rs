//! What `epistle relay test` prints of a refused `AUTH`: the relay's own
//! text, for the operator's terminal only. Nothing stores or sends it; a
//! delivery keeps the codes alone.

use super::super::DeliveryError;
use crate::queue::reply::parse_enhanced;

/// What stands for a text that repeats the credentials.
const LEFT_OUT: &str = "(text left out: it repeats the credentials)";

/// A password shorter than this cannot be looked for in a reply.
const SEARCHABLE_PASSWORD: usize = 4;

/// The error of the reply `raw`, as received, to a refused `AUTH` that sent
/// `token`. When it repeats the credentials, in any letter case or layout,
/// only its code and enhanced status are kept. A common word used as a
/// password therefore drops the text of an ordinary refusal that holds it,
/// on purpose. Otherwise the text stays, without the user name.
pub(super) fn refusal(
	code: u16,
	raw: &str,
	token: &str,
	username: &str,
	password: &str,
) -> DeliveryError {
	let repeats = squash(password).chars().count() < SEARCHABLE_PASSWORD || {
		let folded = [fold(raw, false), fold(raw, true)];
		let encoded = [token.to_string(), encode(password), encode(token)];
		let url_safe = encoded
			.each_ref()
			.map(|text| text.replace('+', "-").replace('/', "_"));
		encoded
			.iter()
			.chain(&url_safe)
			.map(String::as_str)
			.chain([password])
			.any(|secret| {
				let secret = squash(secret.trim_end_matches('='));
				folded.iter().any(|text| text.contains(&secret))
			})
	};
	let shown = |reason: String| {
		let mut words = reason.splitn(3, ' ');
		let code = words.next().unwrap_or_default();
		let head = match words.next().filter(|word| parse_enhanced(word).is_some()) {
			Some(enhanced) => format!("{code} {enhanced}"),
			None => code.to_string(),
		};
		if repeats {
			return format!("{head} {LEFT_OUT}");
		}
		let text = hide(&reason[head.len()..], username);
		format!("{head}{text}")
	};
	match DeliveryError::from_reply(code, raw) {
		DeliveryError::Transient(reason) => DeliveryError::Transient(shown(reason)),
		DeliveryError::Permanent(reason) => DeliveryError::Permanent(shown(reason)),
	}
}

fn encode(text: &str) -> String {
	use base64::Engine;
	base64::engine::general_purpose::STANDARD.encode(text)
}

/// `text` without white space and control characters, in lower case: how
/// both a reply and a secret are compared.
fn squash(text: &str) -> String {
	text.chars()
		.filter(|c| !c.is_whitespace() && !c.is_control())
		.flat_map(char::to_lowercase)
		.collect()
}

/// The text of a reply without its line prefixes, squashed, and with
/// `statuses` without the enhanced status that starts a line too.
fn fold(raw: &str, statuses: bool) -> String {
	raw.lines()
		.map(|line| line.get(4..).unwrap_or(line).trim_start())
		.map(|text| match text.split_once(' ') {
			Some((first, rest)) if statuses && parse_enhanced(first).is_some() => rest,
			_ => text,
		})
		.map(squash)
		.collect()
}

/// `text` with every `name`, in any letter case, blanked.
fn hide(text: &str, name: &str) -> String {
	let chars: Vec<char> = text.chars().collect();
	let name: Vec<char> = name.chars().collect();
	let mut out = String::new();
	let mut index = 0;
	while index < chars.len() {
		let found = !name.is_empty()
			&& chars.get(index..index + name.len()).is_some_and(|part| {
				part.iter()
					.zip(&name)
					.all(|(a, b)| a.to_lowercase().eq(b.to_lowercase()))
			});
		if found {
			out.push_str("***");
			index += name.len();
		} else {
			out.push(chars[index]);
			index += 1;
		}
	}
	out
}

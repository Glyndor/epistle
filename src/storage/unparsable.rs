//! The message for a file that holds secrets and does not parse.
//!
//! The parsers quote the offending line in their own messages, and a
//! type mismatch quotes the value, so a parser's message is never carried:
//! the message names the file and the place it failed at, and nothing else.

/// The message for `file`, a file that does not parse, at `place` (line and
/// column, both counted from 1) when the parser gave one.
pub fn unparsable(file: &str, place: Option<(usize, usize)>) -> String {
	match place {
		Some((line, column)) => {
			format!("{file} cannot be parsed at line {line}, column {column}; repair or remove it")
		}
		None => format!("{file} cannot be parsed; repair or remove it"),
	}
}

/// The place of a TOML error in `text`, from the span the parser reports.
pub fn toml_place(text: &str, error: &toml::de::Error) -> Option<(usize, usize)> {
	let start = error.span()?.start;
	let before = text.get(..start)?;
	let line = before.matches('\n').count() + 1;
	let column = before
		.rsplit('\n')
		.next()
		.map_or(0, |last| last.chars().count())
		+ 1;
	Some((line, column))
}

/// The place of a JSON error, when it has one.
pub fn json_place(error: &serde_json::Error) -> Option<(usize, usize)> {
	(error.line() > 0).then(|| (error.line(), error.column()))
}

/// The message for `file` that does not parse as JSON, with the parser's reason
/// (its unknown field or variant names, and no value) after the place.
pub fn json_reason(file: &str, error: &serde_json::Error) -> String {
	let text = error.to_string();
	let suffix = format!(" at line {} column {}", error.line(), error.column());
	let reason = text.strip_suffix(&suffix).unwrap_or(&text);
	format!(
		"{}: {}",
		unparsable(file, json_place(error)),
		without_values(reason)
	)
}

/// The I/O error for `file` that does not parse as JSON, carrying no value of it.
pub fn json_io_error(file: &str, error: &serde_json::Error) -> std::io::Error {
	std::io::Error::new(
		std::io::ErrorKind::InvalidData,
		unparsable(file, json_place(error)),
	)
}

/// The I/O error for `file` that does not parse as TOML, carrying no value of it.
pub fn toml_io_error(file: &str, text: &str, error: &toml::de::Error) -> std::io::Error {
	std::io::Error::new(
		std::io::ErrorKind::InvalidData,
		unparsable(file, toml_place(text, error)),
	)
}

/// Parse `text`, the text of `file`, as TOML into `T`. A text that does not
/// parse is an `InvalidData` error that carries no value of it.
pub fn parse_toml<T: serde::de::DeserializeOwned>(file: &str, text: &str) -> std::io::Result<T> {
	toml::from_str(text).map_err(|error| toml_io_error(file, text, &error))
}

/// A TOML decode message without the values it quotes. A type or value
/// mismatch keeps only the kind of the value it found; the names of expected
/// types, of keys and of unknown variants or fields stay, since they name
/// options and not values.
pub fn without_values(message: &str) -> String {
	for prefix in ["invalid type: ", "invalid value: "] {
		if let Some(rest) = message.strip_prefix(prefix) {
			let (body, key) = split_key(rest);
			let (kind, expected) = kind_and_expected(body);
			return match expected {
				Some(expected) => format!("{prefix}{kind}{expected}{key}"),
				None => format!("{prefix}{kind}"),
			};
		}
	}
	message.to_string()
}

/// Split the line naming the key, which the TOML parser writes last, from the
/// rest of its message.
fn split_key(rest: &str) -> (&str, &str) {
	const OPENING: &str = "\nin `";
	if let Some(at) = rest.rfind(OPENING) {
		let key = rest[at + OPENING.len()..].strip_suffix('`');
		if key.is_some_and(|key| !key.contains(['`', '\n'])) {
			return rest.split_at(at);
		}
	}
	(rest, "")
}

/// The kind of the value in `body` and, when `body` has the form the parser
/// writes, what was expected instead. A quoted value runs from its first quote
/// or backtick to the last one, so nothing inside it is taken for the rest of
/// the message. An empty expectation is a message that ends at the value; `None`
/// is a form not recognised, of which only the kind is kept.
fn kind_and_expected(body: &str) -> (&str, Option<&str>) {
	const EXPECTED: &str = ", expected ";
	let expected = body.find(EXPECTED);
	let open = body
		.find(['"', '`'])
		.filter(|open| expected.is_none_or(|at| *open < at));
	let head = &body[..open.or(expected).unwrap_or(body.len())];
	let kind = head.split_whitespace().next().unwrap_or_default();
	let after = match open {
		Some(open) => closing_quote(body, open).map(|close| &body[close + 1..]),
		None => Some(&body[head.len()..]),
	};
	let after = after
		.filter(|after| after.is_empty() || (after.starts_with(EXPECTED) && !after.contains('\n')));
	(kind, after)
}

/// Where the value opened at `open` closes: the last quote of the same sort,
/// unless there is none or it is escaped and so belongs to the value.
fn closing_quote(body: &str, open: usize) -> Option<usize> {
	let quote = char::from(body.as_bytes()[open]);
	let close = body.rfind(quote).filter(|close| *close > open)?;
	let escapes = body[..close]
		.bytes()
		.rev()
		.take_while(|byte| *byte == b'\\')
		.count();
	(quote == '`' || escapes % 2 == 0).then_some(close)
}

#[cfg(test)]
mod tests;

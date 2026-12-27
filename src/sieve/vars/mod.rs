//! Sieve variables (RFC 5229): `${name}` substitution into string arguments.

pub(super) mod modifiers;

/// Substitute `${name}` references with set variable values; an unknown
/// variable expands to the empty string. A `${` with no closing `}`, and a
/// `${...}` whose content is not a variable name (RFC 5229 section 3), is kept
/// literally. Nothing is appended past `limit` octets: the result is built no
/// longer than that, not built whole and cut afterwards.
pub(super) fn expand<'a>(
	input: &str,
	lookup: impl Fn(&str) -> Option<&'a str>,
	limit: usize,
) -> String {
	let mut out = String::with_capacity(input.len().min(limit));
	let mut rest = input;
	while let Some(start) = rest.find("${") {
		push_bounded(&mut out, &rest[..start], limit);
		let after = &rest[start + 2..];
		match after.find('}') {
			Some(end) => {
				let name = &after[..end];
				if valid_name(name) {
					push_bounded(&mut out, lookup(name).unwrap_or(""), limit);
				} else {
					push_bounded(&mut out, &rest[start..start + 2 + end + 1], limit);
				}
				rest = &after[end + 1..];
			}
			None => {
				push_bounded(&mut out, &rest[start..], limit);
				return out;
			}
		}
		if out.len() >= limit {
			return out;
		}
	}
	push_bounded(&mut out, rest, limit);
	out
}

/// Whether `name` is a variable reference's name (RFC 5229 section 3):
/// `[namespace.]variable-name`, where the namespace is an identifier followed by
/// variable names, and a variable name is an identifier or decimal digits.
fn valid_name(name: &str) -> bool {
	let parts: Vec<&str> = name.split('.').collect();
	let Some((last, namespace)) = parts.split_last() else {
		return false;
	};
	namespace.first().is_none_or(|first| identifier(first))
		&& namespace.iter().all(|part| variable_name(part))
		&& variable_name(last)
}

fn variable_name(part: &str) -> bool {
	!part.is_empty() && (part.bytes().all(|b| b.is_ascii_digit()) || identifier(part))
}

/// RFC 5228 section 2.3.2.2: a letter or `_`, then letters, digits or `_`.
fn identifier(part: &str) -> bool {
	let mut chars = part.chars();
	matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
		&& chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Append as much of `text` as keeps `out` within `limit` octets, cutting at
/// a character boundary.
fn push_bounded(out: &mut String, text: &str, limit: usize) {
	let room = limit.saturating_sub(out.len());
	let mut end = text.len().min(room);
	while !text.is_char_boundary(end) {
		end -= 1;
	}
	out.push_str(&text[..end]);
}

#[cfg(test)]
mod tests;

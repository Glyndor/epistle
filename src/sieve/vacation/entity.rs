//! `vacation :mime` (RFC 5230 section 4.2): the reason is a MIME entity. The
//! header fields that describe its body are copied into the reply, and the
//! body follows them. A reason that does not parse as an entity is plain text.

use crate::sieve::env::Env;

/// The longest header line, in octets (RFC 5322 section 2.1.1).
pub(crate) const MAX_LINE: usize = 998;

/// The header fields of an entity that a reply keeps (RFC 5230 section 4.2).
const KEPT: [&str; 5] = [
	"Content-Type",
	"Content-Transfer-Encoding",
	"Content-Disposition",
	"Content-Language",
	"MIME-Version",
];

/// An entity a script gave as a reason.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entity {
	/// The kept header fields, each one line without its line break
	/// (`Name: value`), in the order the reason gave them.
	pub headers: Vec<String>,
	/// The body, after the blank line that ends the header block.
	pub body: String,
}

/// The entity `reason` is: a header block that starts the text, is ended by a
/// blank line, holds only lines of at most [`MAX_LINE`] octets without
/// control characters, and gives each kept field at most once. `None` for
/// anything else, which is then plain text.
pub fn parse(reason: &str) -> Option<Entity> {
	let lines: Vec<&str> = reason
		.split('\n')
		.map(|line| line.strip_suffix('\r').unwrap_or(line))
		.collect();
	let end = lines.iter().position(|line| line.is_empty())?;
	if end == 0 {
		return None;
	}
	let mut fields: Vec<String> = Vec::new();
	for line in &lines[..end] {
		if line.len() > MAX_LINE || line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
			return None;
		}
		if line.starts_with([' ', '\t']) {
			// A folded line continues the field before it.
			fields.last_mut()?.push_str(line);
		} else {
			let (name, _) = line.split_once(':')?;
			if name.is_empty() || name.contains([' ', '\t']) {
				return None;
			}
			fields.push((*line).to_string());
		}
	}
	if fields.iter().any(|field| field.len() > MAX_LINE) {
		return None;
	}
	// A body line too long for the reply is sent as plain text, which folds it.
	if lines[end + 1..].iter().any(|line| line.len() > MAX_LINE) {
		return None;
	}
	// Each of these fields may appear once (RFC 2045 section 3, RFC 5322 section 3.6).
	let repeated = KEPT.iter().any(|kept| {
		let count = fields
			.iter()
			.filter(|field| {
				let name = field.split_once(':').map_or("", |(name, _)| name);
				kept.eq_ignore_ascii_case(name)
			})
			.count();
		count > 1
	});
	if repeated {
		return None;
	}
	let headers = fields
		.into_iter()
		.filter(|field| {
			let name = field.split_once(':').map_or("", |(name, _)| name);
			KEPT.iter().any(|kept| kept.eq_ignore_ascii_case(name))
		})
		.collect();
	Some(Entity {
		headers,
		body: lines[end + 1..].join("\n"),
	})
}

/// What a `:mime` reason is once its variables are expanded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Expanded {
	/// The entity, its header lines and body expanded.
	Entity(Entity),
	/// Plain text: an expanded line is too long for an entity.
	Plain(String),
}

/// `entity` with its variables expanded: each kept header line and the body
/// are expanded on their own, each once. Text from a variable cannot end a
/// header line: every control character but TAB in an expanded line becomes
/// one space (a run of them, one space), and a line with no value left is
/// dropped. When an expanded line, or a body line, is over [`MAX_LINE`], the
/// reason is plain text instead: the expanded header lines, a blank line, and
/// the expanded body.
pub(crate) fn expand(entity: &Entity, vars: &mut Env) -> Expanded {
	let headers: Vec<String> = entity
		.headers
		.iter()
		.map(|line| vars.expand(line))
		.collect();
	let body = vars.expand(&entity.body);
	let long = headers.iter().any(|line| line.len() > MAX_LINE)
		|| body.split('\n').any(|line| line.len() > MAX_LINE);
	if long {
		let text = match headers.is_empty() {
			true => body,
			false => format!("{}\n\n{body}", headers.join("\n")),
		};
		return Expanded::Plain(text);
	}
	let headers = headers
		.iter()
		.map(|line| one_line(line))
		.filter(|line| {
			line.split_once(':')
				.is_some_and(|(_, value)| value.bytes().any(|b| b != b' '))
		})
		.collect();
	Expanded::Entity(Entity { headers, body })
}

/// `text` with every control character but TAB replaced by one space, and a
/// run of them by one space.
fn one_line(text: &str) -> String {
	let mut out = String::with_capacity(text.len());
	let mut in_run = false;
	for c in text.chars() {
		if c.is_control() && c != '\t' {
			if !in_run {
				out.push(' ');
			}
			in_run = true;
		} else {
			out.push(c);
			in_run = false;
		}
	}
	out
}

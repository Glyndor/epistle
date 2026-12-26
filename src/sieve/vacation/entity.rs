//! `vacation :mime` (RFC 5230 section 4.2): the reason is a MIME entity. The
//! header fields that describe its body are copied into the reply, and the
//! body follows them. A reason that does not parse as an entity is plain text.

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
/// blank line, and holds only lines of at most [`MAX_LINE`] octets without
/// control characters. `None` for anything else, which is then plain text.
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

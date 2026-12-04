//! Header-parsed `asMessageIds` values (RFC 8621 section 4.1.2.3).

use serde_json::Value;

/// The ids of a `Message-ID`, `In-Reply-To` or `References` value without
/// their angle brackets, or null when the field is missing or holds no valid
/// id. Text outside `<...>` (comments, stray separators) is ignored, and an
/// id with whitespace or control characters is dropped.
pub(super) fn message_ids(value: Option<&str>) -> Value {
	let Some(mut rest) = value else {
		return Value::Null;
	};
	let mut ids = Vec::new();
	while let Some(open) = rest.find('<') {
		let after = &rest[open + 1..];
		let Some(close) = after.find('>') else {
			break;
		};
		// A stray `<` inside the span belongs to the text before the id.
		let id = after[..close].rsplit('<').next().unwrap_or_default();
		if !id.is_empty() && !id.chars().any(|c| c.is_whitespace() || c.is_control()) {
			ids.push(Value::String(id.to_string()));
		}
		rest = &after[close + 1..];
	}
	if ids.is_empty() {
		Value::Null
	} else {
		Value::Array(ids)
	}
}

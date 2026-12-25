//! The `mailto:` URIs the identification headers carry (RFC 6068), with the
//! address percent-encoded so a character the URI grammar gives a meaning
//! cannot carry that meaning into the field.

/// The characters RFC 6068 leaves alone in a `mailto` address: the unreserved
/// set and the delimiters an address spec may carry. Everything else, `%`
/// and `?` and `&` and `/` included, is percent-encoded.
fn kept(byte: u8) -> bool {
	byte.is_ascii_alphanumeric()
		|| byte == b'-'
		|| byte == b'.'
		|| byte == b'_'
		|| byte == b'~'
		|| byte == b'!'
		|| byte == b'$'
		|| byte == b'\''
		|| byte == b'('
		|| byte == b')'
		|| byte == b'*'
		|| byte == b'+'
		|| byte == b','
		|| byte == b';'
		|| byte == b':'
		|| byte == b'@'
}

/// A `mailto:` URI naming `address`, percent-encoded per RFC 6068 so a `?`,
/// an `&` or a `%` in the address cannot read as a query separator.
pub fn uri(address: &str) -> String {
	format!(
		"<mailto:{}>",
		super::percent::encode(address.as_bytes(), kept)
	)
}

/// The `mailto:` URI a `List-Unsubscribe` carries: `address` with the
/// unsubscribe subject. Nothing on the server answers it.
pub fn unsubscribe(address: &str) -> String {
	format!(
		"<mailto:{}?subject=unsubscribe>",
		super::percent::encode(address.as_bytes(), kept)
	)
}

#[cfg(test)]
mod tests;

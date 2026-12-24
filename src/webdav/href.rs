use std::path::Path;

/// The characters a path segment leaves alone: the unreserved set of RFC 3986.
/// Everything else, `%` and `/` included, is percent-encoded.
fn kept(byte: u8) -> bool {
	byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || byte == b'_' || byte == b'~'
}

pub(super) fn segment(name: &str) -> String {
	crate::util::percent::encode(name.as_bytes(), kept)
}

pub(super) fn canonical(uri_path: &str) -> Option<String> {
	let decoded = String::from_utf8(crate::util::percent::decode(uri_path)).ok()?;
	Some(
		decoded
			.split('/')
			.map(segment)
			.collect::<Vec<_>>()
			.join("/"),
	)
}

pub(super) fn resource(root: &Path, disk: &Path) -> Option<String> {
	let relative = disk.strip_prefix(root).ok()?;
	let segments = relative
		.components()
		.map(|part| part.as_os_str().to_str().map(segment))
		.collect::<Option<Vec<_>>>()?;
	Some(format!("/{}", segments.join("/")))
}

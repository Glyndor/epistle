//! The closing marker that tells a complete pg_dump from a cut one. It detects
//! truncation only: it is text, so anyone who writes a `database.sql` can end it
//! with the marker, and it says nothing about what the SQL does or where the
//! file came from.

/// The number of bytes at the end of a dump that the marker is looked for in.
pub(in crate::cli::backup) const CLOSING_WINDOW: usize = 1024;

/// True when `stdout` ends with the closing marker of a complete pg_dump.
/// pg_dump closes with `-- PostgreSQL database dump complete`, then a bare
/// `--` line and, since the releases of August 2025, a `\unrestrict <key>`
/// line. Only the marker followed by those lines (and blank ones) counts;
/// anything else after it, or no marker in the tail, is a cut dump. Only the
/// last [`CLOSING_WINDOW`] bytes are read, so a caller that holds only that
/// tail of a dump gets the same answer.
pub(in crate::cli::backup) fn output_ends_with_pg_dump_complete(stdout: &[u8]) -> bool {
	const MARKER: &str = "-- PostgreSQL database dump complete";
	let tail = &stdout[stdout.len().saturating_sub(CLOSING_WINDOW)..];
	let tail = String::from_utf8_lossy(tail);
	let Some(at) = tail.rfind(MARKER) else {
		return false;
	};
	if !tail[..at].is_empty() && !tail[..at].ends_with('\n') {
		return false;
	}
	let mut rest = tail[at + MARKER.len()..].lines();
	rest.next().is_none_or(|same_line| same_line.is_empty())
		&& rest.all(|line| {
			let line = line.trim_end();
			line.is_empty() || line == "--" || line.starts_with("\\unrestrict ")
		})
}

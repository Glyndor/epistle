//! URL host extraction from a MIME message body.
//!
//! Used by the URI DNSBL screen to feed [`crate::dnsbl::Dnsbl::check_url_hosts`].
//! Only the host of every `http://` / `https://` URL is returned, never the
//! path, query, or credentials, and only the first `cap` unique hosts in
//! order of appearance.

use std::collections::HashSet;

use crate::antispam::attachments::walk::{Limits, walk_text};
use crate::antispam::scoring_text::{MAX_DEPTH, MAX_PARTS};

/// Maximum number of body bytes scanned (256 KiB). Beyond this the rest is
/// ignored to keep the extraction bounded.
pub const MAX_SCAN_BYTES: usize = 256 * 1024;

/// Default cap when the caller does not specify one. Mirrors the URIBL
/// guidance of "first few dozen" hosts.
pub const DEFAULT_HOST_CAP: usize = 50;

// Test-only step counter incremented once per byte the scheme scan
// examines. Lets a regression test assert the per-call work stays
// bounded (linear in the scan window, not quadratic in the number of
// matches). The counter is per-thread so parallel tests do not
// observe each other's increments.
#[cfg(test)]
thread_local! {
	static SCAN_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// What a read of a whole message found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MessageHosts {
	/// Unique hosts in order of appearance, at most the cap.
	pub hosts: Vec<String>,
	/// Some of the message's text was not read (a part was cut short or the
	/// walk stopped), or a host beyond the cap was left out. Reaching the cap
	/// with nothing left out is not incomplete.
	pub incomplete: bool,
}

/// The hosts of the URLs a reader of the message `raw` is shown: the decoded
/// text of every text part, walked as the classifier walks it, within
/// [`MAX_SCAN_BYTES`] of decoded text. A message the walk cannot follow, one
/// whose parts two readers could split differently, or one with a text part
/// the walk had to cut short, is also read as its raw bytes, so no reading is
/// skipped. The result holds at most `cap` hosts; it is `incomplete` only when
/// some text was not read or a host beyond `cap` was left out, so a message
/// with exactly `cap` hosts is not incomplete.
pub fn message_hosts(raw: &[u8], cap: usize) -> MessageHosts {
	// One host past the cap is kept while reading, so that a host beyond the
	// cap is told apart from a cap reached with nothing left out.
	let mut found = Found {
		hosts: Vec::new(),
		seen: HashSet::new(),
		cap: cap.saturating_add(1),
		incomplete: false,
	};
	let limits = Limits {
		max_depth: MAX_DEPTH,
		max_parts: MAX_PARTS,
		max_decoded: MAX_SCAN_BYTES,
		deadline: None,
	};
	let mut ambiguous = false;
	let mut cut = false;
	let walked = walk_text(raw, &limits, |leaf| {
		ambiguous |= leaf.ambiguous;
		let text = leaf.declared_type.starts_with("text/")
			|| leaf
				.declared_types
				.iter()
				.any(|declared| declared.starts_with("text/"));
		if !text {
			return;
		}
		cut |= leaf.truncated;
		let html = leaf.declared_type == "text/html"
			&& !leaf.declared_types.is_empty()
			&& leaf
				.declared_types
				.iter()
				.all(|declared| declared == "text/html");
		found.read_part(&leaf.content, html, &leaf.charsets);
		for content in &leaf.alternates {
			found.read_part(content, html, &leaf.charsets);
		}
	});
	found.incomplete |= cut || walked.stopped.is_some();
	if ambiguous || walked.ambiguous || walked.stopped.is_some() || cut {
		for host in extract_hosts(raw, cap.saturating_add(1)) {
			found.add(host);
		}
	}
	if found.hosts.len() > cap {
		found.hosts.truncate(cap);
		found.incomplete = true;
	}
	MessageHosts {
		hosts: found.hosts,
		incomplete: found.incomplete,
	}
}

/// The unique hosts of the URLs in `text`, which is already decoded from its
/// transfer encoding: quoted-printable is not unfolded a second time.
pub fn text_hosts(text: &[u8], cap: usize) -> Vec<String> {
	let mut out = Vec::new();
	let mut seen: HashSet<String> = HashSet::new();
	scan_hosts(text, cap, &mut out, &mut seen);
	out
}

/// Scan at most the first [`MAX_SCAN_BYTES`] bytes of the raw `body` and return
/// up to `cap` unique URL hosts (deduped, lower-cased, IP literals and
/// `localhost` dropped). Quoted-printable soft breaks (`=\r\n`) are unfolded
/// and `=3D` is decoded back to `=`; base64 is not decoded here, so a message
/// read through [`message_hosts`] takes its text parts decoded instead.
///
/// The returned strings are normalized A-label form (the DNS encoding);
/// Unicode and percent-encoded host spellings share the same lookup.
pub fn extract_hosts(body: &[u8], cap: usize) -> Vec<String> {
	let scan_window = if body.len() > MAX_SCAN_BYTES {
		&body[..MAX_SCAN_BYTES]
	} else {
		body
	};
	text_hosts(&unfold_quoted_printable(scan_window), cap)
}

/// The hosts found so far across every part, with one shared cap.
struct Found {
	hosts: Vec<String>,
	seen: HashSet<String>,
	cap: usize,
	incomplete: bool,
}

impl Found {
	/// Scan one text part: as sent, and once more for each other reading of a
	/// UTF-16 part.
	fn read_part(&mut self, bytes: &[u8], html: bool, charsets: &[String]) {
		// The text as the declared charsets read it; when none of them is one
		// the decoder knows, or none is declared, the bytes are read as they are.
		let mut read = false;
		for charset in charsets {
			if let Some(text) = crate::util::encoded_word::bytes_to_text(charset, bytes.to_vec()) {
				self.read_text(text.as_bytes(), html);
				read = true;
			}
		}
		if !read {
			self.read_text(bytes, html);
		}
		// UTF-16 is not one of the decoder's charsets, so it is read here in
		// both byte orders.
		let utf16 = bytes.contains(&0)
			|| charsets.iter().any(|charset| {
				let charset = charset.to_ascii_lowercase();
				charset.contains("utf-16")
					|| charset.contains("utf16")
					|| charset.contains("unicode")
			});
		if utf16 {
			for little in [true, false] {
				let (pairs, _) = bytes.as_chunks::<2>();
				let units = pairs.iter().map(|pair| {
					if little {
						u16::from_le_bytes(*pair)
					} else {
						u16::from_be_bytes(*pair)
					}
				});
				let text: String = char::decode_utf16(units)
					.map(|unit| unit.unwrap_or('\u{fffd}'))
					.collect();
				self.read_text(text.as_bytes(), html);
			}
		}
	}

	/// Scan decoded text; in HTML, character references are resolved first so
	/// that a link target spelled with them is read as the browser reads it.
	fn read_text(&mut self, bytes: &[u8], html: bool) {
		if html {
			let text = decode_char_refs(&String::from_utf8_lossy(bytes));
			self.scan(text.as_bytes());
		} else {
			self.scan(bytes);
		}
	}

	fn scan(&mut self, bytes: &[u8]) {
		if self.hosts.len() < self.cap {
			scan_hosts(bytes, self.cap, &mut self.hosts, &mut self.seen);
		}
	}

	fn add(&mut self, host: String) {
		if self.hosts.len() < self.cap && self.seen.insert(host.clone()) {
			self.hosts.push(host);
		}
	}
}

/// Longest character reference read, in characters, from its `&` to its `;`.
const MAX_REFERENCE: usize = 32;

/// Resolve the character references of HTML text, keeping its markup: a
/// reference that is not valid stays as it is.
fn decode_char_refs(text: &str) -> String {
	let mut out = String::with_capacity(text.len());
	let mut rest = text;
	while let Some(at) = rest.find('&') {
		out.push_str(&rest[..at]);
		let tail = &rest[at..];
		match tail
			.char_indices()
			.take(MAX_REFERENCE)
			.find(|&(_, c)| c == ';')
		{
			Some((semi, _)) => {
				let end = semi + 1;
				mail_parser::decoders::html::add_html_token(
					&mut out,
					&tail.as_bytes()[..end],
					false,
				);
				rest = &tail[end..];
			}
			None => {
				out.push('&');
				rest = &tail[1..];
			}
		}
	}
	out.push_str(rest);
	out
}

/// Unfold quoted-printable soft breaks (`=\r\n` and `=\n`) and decode `=XX`
/// hex escapes (notably `=3D` → `=`). Other `=XX` escapes are passed through
/// as their literal bytes; only the ones that change URL detection are
/// decoded, which keeps the implementation focused and avoids turning the
/// extractor into a general QP decoder.
fn unfold_quoted_printable(input: &[u8]) -> Vec<u8> {
	let mut out = Vec::with_capacity(input.len());
	let mut i = 0;
	while i < input.len() {
		let b = input[i];
		if b == b'=' && i + 1 < input.len() {
			let next = input[i + 1];
			if next == b'\r' && i + 2 < input.len() && input[i + 2] == b'\n' {
				i += 3;
				continue;
			}
			if next == b'\n' {
				i += 2;
				continue;
			}
			if i + 2 < input.len()
				&& let Some(decoded) = hex_byte(next, input[i + 2])
			{
				out.push(decoded);
				i += 3;
				continue;
			}
		}
		out.push(b);
		i += 1;
	}
	out
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
	let h = hex_value(hi)?;
	let l = hex_value(lo)?;
	Some((h << 4) | l)
}

fn hex_value(b: u8) -> Option<u8> {
	match b {
		b'0'..=b'9' => Some(b - b'0'),
		b'a'..=b'f' => Some(b - b'a' + 10),
		b'A'..=b'F' => Some(b - b'A' + 10),
		_ => None,
	}
}

/// Single forward scan that recognises `http://` and `https://` without
/// re-scanning the suffix on every match. Hosts are deduplicated and
/// bounded inline so the function never materialises more than `cap`
/// unique results, and the scan stops as soon as the cap is reached.
fn scan_hosts(
	input: &[u8],
	cap: usize,
	out: &mut Vec<String>,
	seen: &mut std::collections::HashSet<String>,
) {
	let bytes = input;
	let mut i = 0usize;
	while i < bytes.len() {
		#[cfg(test)]
		SCAN_STEPS.with(|c| c.set(c.get() + 1));
		// Fast path: match `http://` (7 bytes) or `https://` (8 bytes) at
		// the current position. A direct byte compare is O(1) per
		// position; the old `find_subslice(rest, b"http://")` call was
		// O(rest) and made the whole scan quadratic when the body held
		// many URLs.
		if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"http://") {
			let host_start = i + 7;
			let (host, consumed) = read_host(&bytes[host_start..]);
			i = host_start + consumed;
			push_unique(host, cap, out, seen);
			if out.len() >= cap {
				return;
			}
			continue;
		}
		if i + 8 <= bytes.len() && bytes[i..i + 8].eq_ignore_ascii_case(b"https://") {
			let host_start = i + 8;
			let (host, consumed) = read_host(&bytes[host_start..]);
			i = host_start + consumed;
			push_unique(host, cap, out, seen);
			if out.len() >= cap {
				return;
			}
			continue;
		}
		i += 1;
	}
}

fn push_unique(
	host: Option<String>,
	cap: usize,
	out: &mut Vec<String>,
	seen: &mut std::collections::HashSet<String>,
) {
	if let Some(host) = host
		&& seen.insert(host.clone())
		&& out.len() < cap
	{
		out.push(host);
	}
}

/// Read the authority after a scheme and normalize its host with the URL
/// parser. Userinfo and ports are excluded; percent escapes and IDNA are
/// resolved before validation and deduplication.
fn read_host(input: &[u8]) -> (Option<String>, usize) {
	let end = input
		.iter()
		.position(|b| b.is_ascii_whitespace() || b"/\\?#<>\"".contains(b))
		.unwrap_or(input.len());
	let host = std::str::from_utf8(&input[..end])
		.ok()
		.and_then(|authority| {
			let authority = authority.trim_end_matches(['\'', ')', '}', ',', ';', '.']);
			let url = url::Url::parse(&format!("http://{authority}/")).ok()?;
			match url.host()? {
				url::Host::Domain(host) => normalize_host(host.as_bytes()),
				_ => None,
			}
		});
	(host, end)
}

#[cfg(test)]
#[allow(dead_code)]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
	if needle.is_empty() || haystack.len() < needle.len() {
		return None;
	}
	for i in 0..=(haystack.len() - needle.len()) {
		#[cfg(test)]
		SCAN_STEPS.with(|c| c.set(c.get() + 1));
		if &haystack[i..i + needle.len()] == needle {
			return Some(i);
		}
	}
	None
}

fn normalize_host(raw: &[u8]) -> Option<String> {
	let mut end = raw.len();
	while end > 0 && raw[end - 1] == b'.' {
		end -= 1;
	}
	if end == 0 {
		return None;
	}
	let host = std::str::from_utf8(&raw[..end]).ok()?;
	let lower = host.to_ascii_lowercase();
	if is_ip_literal(&lower) || lower == "localhost" {
		return None;
	}
	if !lower.contains('.') {
		return None;
	}
	for label in lower.split('.') {
		if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
			return None;
		}
	}
	Some(lower)
}

fn is_ip_literal(host: &str) -> bool {
	host.parse::<std::net::IpAddr>().is_ok()
}

/// Reset and read the test-only step counter. Returns the counter to zero
/// and hands the previous total to the caller so a test can assert the
/// delta a single `extract_hosts` call contributed.
#[cfg(test)]
fn reset_scan_steps() -> u64 {
	SCAN_STEPS.with(|c| c.replace(0))
}

#[cfg(test)]
mod tests;

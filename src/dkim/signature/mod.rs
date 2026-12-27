//! `DKIM-Signature` header parsing (RFC 6376 section 3.5) and the rule each
//! signing algorithm follows about which bytes its signature covers.

use std::borrow::Cow;

/// Canonicalization mode (RFC 6376 section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canon {
	Simple,
	Relaxed,
}

/// Signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
	RsaSha256,
	Ed25519Sha256,
}

impl Algorithm {
	/// The bytes a signature of this algorithm covers, given the canonicalized
	/// signing input.
	///
	/// `rsa-sha256` hashes the input inside the PKCS#1 v1.5 padding, so its
	/// signature covers the input itself. `ed25519-sha256` (RFC 8463 section
	/// 3) computes a SHA-256 digest of the input and signs that digest,
	/// because PureEdDSA has no hash step of its own.
	///
	/// The signer and the verifier both ask here, so the two cannot drift
	/// apart on which bytes the signature covers.
	pub fn signed_bytes<'a>(&self, input: &'a [u8]) -> Cow<'a, [u8]> {
		match self {
			Algorithm::RsaSha256 => Cow::Borrowed(input),
			Algorithm::Ed25519Sha256 => Cow::Owned(
				ring::digest::digest(&ring::digest::SHA256, input)
					.as_ref()
					.to_vec(),
			),
		}
	}
}

/// A parsed DKIM-Signature header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
	pub algorithm: Algorithm,
	pub domain: String,
	pub selector: String,
	pub signed_headers: Vec<String>,
	pub body_hash: Vec<u8>,
	pub signature: Vec<u8>,
	pub header_canon: Canon,
	pub body_canon: Canon,
	/// `l=` body length limit, if present.
	pub body_length: Option<usize>,
	/// `x=` expiration (UNIX seconds), if present.
	pub expiration: Option<u64>,
	/// `i=` identity (the AUID the signer speaks for), if present.
	pub identity: Option<String>,
}

/// Why a signature header could not be used: always a permerror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureError(pub String);

/// The most tags a signature may carry before it is refused.
const MAX_TAGS: usize = 64;
const MAX_DNS_NAME_BYTES: usize = 253;

/// The most names a `h=` tag may list.
///
/// The list of signed headers is the one part of a signature whose length
/// the sender alone controls, and every name in it costs the verifier a
/// lookup. A message carries a handful of header fields, so a name count
/// past this one describes a signature no real message could satisfy: it is
/// refused while the tag is read, before the list is built.
pub const MAX_SIGNED_HEADER_NAMES: usize = 256;

/// Parse the value of a `DKIM-Signature` header.
pub fn parse(value: &str) -> Result<Signature, SignatureError> {
	let mut version = None;
	let mut algorithm = None;
	let mut domain = None;
	let mut selector = None;
	let mut signed_headers = None;
	let mut body_hash = None;
	let mut signature = None;
	let mut header_canon = Canon::Simple;
	let mut body_canon = Canon::Simple;
	let mut body_length = None;
	let mut expiration = None;
	let mut identity = None;
	let mut seen: Vec<&str> = Vec::new();

	for tag in value.split(';') {
		let tag = tag.trim();
		if tag.is_empty() {
			continue;
		}
		let (name, tag_value) = tag
			.split_once('=')
			.ok_or_else(|| SignatureError(format!("malformed tag \"{tag}\"")))?;
		// A tag name may appear once: a list that repeats one is invalid
		// as a whole, whatever the tag (RFC 6376 section 3.2).
		let name = name.trim();
		if seen.contains(&name) {
			return Err(SignatureError(format!("repeated tag \"{name}\"")));
		}
		// A signature carries about ten tags. The cap keeps the search
		// above from growing with the size of a hostile header.
		if seen.len() >= MAX_TAGS {
			return Err(SignatureError("too many tags".into()));
		}
		seen.push(name);
		// Tag values may contain folding whitespace; strip it all.
		let compact: String = tag_value.chars().filter(|c| !c.is_whitespace()).collect();
		match name {
			"v" => version = Some(compact),
			"a" => {
				algorithm = Some(match compact.as_str() {
					"rsa-sha256" => Algorithm::RsaSha256,
					"ed25519-sha256" => Algorithm::Ed25519Sha256,
					other => {
						return Err(SignatureError(format!("unsupported algorithm {other}")));
					}
				});
			}
			"d" => domain = Some(host_name(compact.to_ascii_lowercase(), "d")?),
			"s" => selector = Some(host_name(compact.to_ascii_lowercase(), "s")?),
			"h" => {
				// The list is read with a budget: past it the signature is
				// refused, and the names after the budget are never held
				// in memory.
				let mut names = Vec::new();
				for name in compact.split(':') {
					if names.len() == MAX_SIGNED_HEADER_NAMES {
						return Err(SignatureError(format!(
							"h= lists more than {MAX_SIGNED_HEADER_NAMES} header names"
						)));
					}
					names.push(name.to_ascii_lowercase());
				}
				signed_headers = Some(names);
			}
			"bh" => body_hash = Some(decode_base64(&compact, "bh")?),
			"b" => signature = Some(decode_base64(&compact, "b")?),
			"c" => {
				let (header, body) = compact
					.split_once('/')
					.unwrap_or((compact.as_str(), "simple"));
				header_canon = parse_canon(header)?;
				body_canon = parse_canon(body)?;
			}
			"l" => {
				body_length = Some(
					compact
						.parse()
						.map_err(|_| SignatureError("invalid l= tag".into()))?,
				);
			}
			"x" => {
				expiration = Some(
					compact
						.parse()
						.map_err(|_| SignatureError("invalid x= tag".into()))?,
				);
			}
			"i" => {
				// The AUID names the user the signer speaks for; its domain
				// has to be the signing domain or a subdomain of it
				// (RFC 6376 section 3.5).
				let Some((_local, identity_domain)) = compact.rsplit_once('@') else {
					return Err(SignatureError("invalid i= tag".into()));
				};
				if identity_domain.is_empty() {
					return Err(SignatureError("invalid i= tag".into()));
				}
				identity = Some(compact);
			}
			// Unknown tags must be ignored (section 3.2).
			_ => {}
		}
	}

	if version.as_deref() != Some("1") {
		return Err(SignatureError("v= must be 1".into()));
	}
	let signed_headers = signed_headers.ok_or_else(|| SignatureError("missing h= tag".into()))?;
	// The From header must be signed (section 5.4).
	if !signed_headers.iter().any(|h| h == "from") {
		return Err(SignatureError("h= does not cover From".into()));
	}
	Ok(Signature {
		algorithm: algorithm.ok_or_else(|| SignatureError("missing a= tag".into()))?,
		domain: domain.ok_or_else(|| SignatureError("missing d= tag".into()))?,
		selector: selector.ok_or_else(|| SignatureError("missing s= tag".into()))?,
		signed_headers,
		body_hash: body_hash.ok_or_else(|| SignatureError("missing bh= tag".into()))?,
		signature: signature.ok_or_else(|| SignatureError("missing b= tag".into()))?,
		header_canon,
		body_canon,
		body_length,
		expiration,
		identity,
	})
}

/// A `d=` or `s=` value names a DNS name, and it is written into the
/// results: anything that is not a DNS name makes the signature unusable.
/// A selector may carry `_` (RFC 6376 section 3.1), as in `mail_2024`.
fn host_name(value: String, tag: &str) -> Result<String, SignatureError> {
	if is_dns_name(&value) {
		Ok(value)
	} else {
		Err(SignatureError(format!("{tag}= is not a host name")))
	}
}

/// Whether `value` is dot-separated labels of ASCII letters, digits,
/// hyphens and underscores, each 1 to 63 bytes, 253 bytes in all.
fn is_dns_name(value: &str) -> bool {
	!value.is_empty()
		&& value.len() <= MAX_DNS_NAME_BYTES
		&& value.split('.').all(|label| {
			(1..=63).contains(&label.len())
				&& label
					.bytes()
					.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
		})
}

/// Remove the value of the `b=` tag from a `DKIM-Signature` value, keeping
/// the tag: the bytes run up to and including its `=` (RFC 6376 section 3.7).
/// The tag name is what precedes the first `=` of a tag, white space around
/// it included, so `b =` and `b\r\n\t=` are stripped as well.
pub(crate) fn strip_b(value: &str) -> String {
	value
		.split(';')
		.map(|tag| match tag.split_once('=') {
			Some((name, _)) if name.trim() == "b" => tag[..name.len() + 1].to_string(),
			_ => tag.to_string(),
		})
		.collect::<Vec<_>>()
		.join(";")
}

fn parse_canon(text: &str) -> Result<Canon, SignatureError> {
	match text {
		"simple" => Ok(Canon::Simple),
		"relaxed" => Ok(Canon::Relaxed),
		other => Err(SignatureError(format!("unknown canonicalization {other}"))),
	}
}

fn decode_base64(text: &str, tag: &str) -> Result<Vec<u8>, SignatureError> {
	use base64::Engine;
	base64::engine::general_purpose::STANDARD
		.decode(text)
		.map_err(|_| SignatureError(format!("invalid base64 in {tag}= tag")))
}

#[cfg(test)]
mod tests;

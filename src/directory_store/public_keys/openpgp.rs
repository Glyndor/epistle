//! A small reader of OpenPGP packets (RFC 9580), bounded in the number of
//! packets and in every length. It reads enough of a transferable public key
//! to tell that it is one certificate, which addresses its user identifiers
//! name, and what its fingerprint is. It verifies no signature.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256};

use super::{KeyError, push_address};
use crate::evidence::record::to_hex;

/// The most packets one certificate may hold.
pub(super) const MAX_PACKETS: usize = 256;

const SIGNATURE: u8 = 2;
const SECRET_KEY: u8 = 5;
const PUBLIC_KEY: u8 = 6;
const SECRET_SUBKEY: u8 = 7;
const MARKER: u8 = 10;
const TRUST: u8 = 12;
const USER_ID: u8 = 13;
const PUBLIC_SUBKEY: u8 = 14;
const USER_ATTRIBUTE: u8 = 17;
const PADDING: u8 = 21;

/// What was read of a certificate.
pub(super) struct Certificate {
	pub(super) fingerprint: String,
	pub(super) addresses: Vec<String>,
}

/// The binary form of an ASCII armored public key block.
pub(super) fn dearmor(text: &str) -> Result<Vec<u8>, KeyError> {
	let mut lines = text.lines().map(str::trim).skip(1);
	// The armor headers end at the first blank line.
	let mut ended = false;
	for line in lines.by_ref() {
		if line.is_empty() {
			ended = true;
			break;
		}
		if !line.contains(':') {
			return Err(KeyError::Invalid("the armor headers do not end"));
		}
	}
	if !ended {
		return Err(KeyError::Invalid("the armor is cut short"));
	}
	let mut body = String::new();
	let mut closed = false;
	for line in lines.by_ref() {
		if line == "-----END PGP PUBLIC KEY BLOCK-----" {
			closed = true;
			break;
		}
		// The line that starts with `=` is the checksum.
		if !line.starts_with('=') {
			body.push_str(line);
		}
	}
	if !closed {
		return Err(KeyError::Invalid("the armor is cut short"));
	}
	if lines.any(|line| !line.is_empty()) {
		return Err(KeyError::Invalid("more than one block in the file"));
	}
	BASE64
		.decode(body)
		.map_err(|_| KeyError::Invalid("the armor is not base64"))
}

/// One packet of `bytes` and what follows it.
fn packet(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), KeyError> {
	let cut = || KeyError::Invalid("a packet is cut short");
	let (&first, rest) = bytes.split_first().ok_or_else(cut)?;
	if first & 0x80 == 0 {
		return Err(KeyError::Invalid("not an OpenPGP packet"));
	}
	let (tag, length, rest) = if first & 0x40 != 0 {
		let (&octet, rest) = rest.split_first().ok_or_else(cut)?;
		let (length, rest) = match octet {
			0..=191 => (usize::from(octet), rest),
			192..=223 => {
				let (&second, rest) = rest.split_first().ok_or_else(cut)?;
				(
					((usize::from(octet) - 192) << 8) + usize::from(second) + 192,
					rest,
				)
			}
			255 => big_endian(rest, 4)?,
			_ => return Err(KeyError::Invalid("a partial packet length")),
		};
		(first & 0x3f, length, rest)
	} else {
		let octets = match first & 0x03 {
			0 => 1,
			1 => 2,
			2 => 4,
			_ => return Err(KeyError::Invalid("a packet of indeterminate length")),
		};
		let (length, rest) = big_endian(rest, octets)?;
		((first >> 2) & 0x0f, length, rest)
	};
	if length > rest.len() {
		return Err(cut());
	}
	let (body, after) = rest.split_at(length);
	Ok((tag, body, after))
}

fn big_endian(bytes: &[u8], octets: usize) -> Result<(usize, &[u8]), KeyError> {
	if bytes.len() < octets {
		return Err(KeyError::Invalid("a packet is cut short"));
	}
	let (number, rest) = bytes.split_at(octets);
	let value = number
		.iter()
		.fold(0_u64, |value, &octet| (value << 8) | u64::from(octet));
	let value = usize::try_from(value).map_err(|_| KeyError::TooLarge)?;
	Ok((value, rest))
}

/// The fingerprint of a primary key packet (RFC 9580 section 5.5.4).
fn fingerprint(body: &[u8]) -> Result<String, KeyError> {
	let short = || KeyError::Invalid("the public key packet is cut short");
	// Version, creation time and algorithm come first in every version.
	if body.len() < 6 {
		return Err(short());
	}
	let digest = match body[0] {
		4 => {
			let length = u16::try_from(body.len()).map_err(|_| KeyError::TooLarge)?;
			let mut context = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
			context.update(&[0x99]);
			context.update(&length.to_be_bytes());
			context.update(body);
			context.finish()
		}
		version @ (5 | 6) => {
			let length = u32::try_from(body.len()).map_err(|_| KeyError::TooLarge)?;
			let mut context = Context::new(&SHA256);
			context.update(&[if version == 5 { 0x9a } else { 0x9b }]);
			context.update(&length.to_be_bytes());
			context.update(body);
			context.finish()
		}
		_ => return Err(KeyError::Invalid("a key version this server does not read")),
	};
	Ok(to_hex(digest.as_ref()))
}

/// The address a user identifier names: what is between the last `<` and a
/// closing `>`, or the whole identifier when it is an address.
fn address_of(user_id: &str) -> Option<&str> {
	let user_id = user_id.trim();
	let address = match user_id.strip_suffix('>') {
		Some(head) => head.rsplit_once('<')?.1,
		None => user_id,
	};
	(address.contains('@') && !address.contains(char::is_whitespace)).then_some(address)
}

/// Read `bytes` as exactly one certificate.
pub(super) fn read(mut bytes: &[u8]) -> Result<Certificate, KeyError> {
	let mut primary = None;
	let mut user_ids = 0_usize;
	let mut addresses = Vec::new();
	let mut packets = 0_usize;
	while !bytes.is_empty() {
		packets += 1;
		if packets > MAX_PACKETS {
			return Err(KeyError::Invalid("too many packets"));
		}
		let (tag, body, rest) = packet(bytes)?;
		bytes = rest;
		match tag {
			SECRET_KEY | SECRET_SUBKEY => return Err(KeyError::Private),
			MARKER | PADDING => {}
			PUBLIC_KEY if primary.is_none() => primary = Some(fingerprint(body)?),
			PUBLIC_KEY => {
				return Err(KeyError::Invalid("more than one certificate"));
			}
			_ if primary.is_none() => {
				return Err(KeyError::Invalid("no public key at the start"));
			}
			USER_ID => {
				user_ids += 1;
				if let Some(address) = std::str::from_utf8(body).ok().and_then(address_of) {
					push_address(&mut addresses, address)?;
				}
			}
			SIGNATURE | TRUST | PUBLIC_SUBKEY | USER_ATTRIBUTE => {}
			_ => return Err(KeyError::Invalid("a packet a certificate does not hold")),
		}
	}
	let fingerprint = primary.ok_or(KeyError::Invalid("no public key in the file"))?;
	if user_ids == 0 {
		return Err(KeyError::Invalid("no user identifier"));
	}
	Ok(Certificate {
		fingerprint,
		addresses,
	})
}

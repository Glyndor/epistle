//! Credential secrets: how a random one is made, and the types that hold a
//! secret in memory.

use std::borrow::Cow;
use std::fmt;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer};
use zeroize::{Zeroize, Zeroizing};

/// A secret whose bytes are cleared when it is dropped, and which `Debug`
/// never prints. It reads and writes like the value it holds.
///
/// Only the buffer held here is cleared: a copy made from it, or one a growing
/// buffer left behind before it arrived, is not.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret<T: Zeroize>(Zeroizing<T>);

impl<T: Zeroize> Secret<T> {
	/// Take ownership of `value`; its buffer moves here without a copy.
	pub fn new(value: T) -> Self {
		Secret(Zeroizing::new(value))
	}
}

impl<T: Zeroize> Deref for Secret<T> {
	type Target = T;

	fn deref(&self) -> &T {
		&self.0
	}
}

impl<T: Zeroize> DerefMut for Secret<T> {
	fn deref_mut(&mut self) -> &mut T {
		&mut self.0
	}
}

/// Read as the value itself, which then lives only in the wiped buffer.
impl<'de, T: Zeroize + Deserialize<'de>> Deserialize<'de> for Secret<T> {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		T::deserialize(deserializer).map(Secret::new)
	}
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("<redacted>")
	}
}

/// A password in the form it is judged, compared or hashed in. It borrows the
/// candidate when that form is the candidate itself; a copy of its own (a
/// normalised form) is cleared when this is dropped. `Debug` never prints it.
#[derive(PartialEq, Eq)]
pub struct Judged<'a>(Cow<'a, str>);

impl<'a> Judged<'a> {
	/// Hold `form`.
	pub fn new(form: Cow<'a, str>) -> Self {
		Judged(form)
	}

	/// The form as a secret of its own, for work that outlives the candidate.
	pub fn into_secret(mut self) -> Secret<String> {
		Secret::new(std::mem::take(&mut self.0).into_owned())
	}
}

impl Drop for Judged<'_> {
	fn drop(&mut self) {
		if let Cow::Owned(form) = &mut self.0 {
			form.zeroize();
		}
	}
}

impl Deref for Judged<'_> {
	type Target = str;

	fn deref(&self) -> &str {
		&self.0
	}
}

impl AsRef<str> for Judged<'_> {
	fn as_ref(&self) -> &str {
		&self.0
	}
}

impl PartialEq<&str> for Judged<'_> {
	fn eq(&self, other: &&str) -> bool {
		self.0 == *other
	}
}

impl fmt::Debug for Judged<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("<redacted>")
	}
}

/// Generate a strong random credential secret: 32 bytes from the system CSPRNG,
/// base32-encoded (unpadded, lowercase) for an easy-to-copy ~52-character
/// string. `None` if the CSPRNG cannot produce bytes (fail closed).
pub fn generate_secret() -> Option<String> {
	use ring::rand::SecureRandom;
	let mut bytes = [0u8; 32];
	ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
	// RFC 4648 base32 lowercase, no padding.
	const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
	let mut out = String::with_capacity(52);
	let mut buffer: u32 = 0;
	let mut bits = 0u32;
	for &byte in &bytes {
		buffer = (buffer << 8) | byte as u32;
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			let index = ((buffer >> bits) & 0x1f) as usize;
			out.push(ALPHABET[index] as char);
		}
	}
	if bits > 0 {
		let index = ((buffer << (5 - bits)) & 0x1f) as usize;
		out.push(ALPHABET[index] as char);
	}
	Some(out)
}

#[cfg(test)]
mod tests;

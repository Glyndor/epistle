//! Recovery codes: ten single-use codes of 80 bits, written as
//! `abcd-efgh-ijkl-mnop` and kept as argon2id hashes.
//!
//! The codes of one set share a salt, so checking a candidate costs one hash
//! however many codes are left.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};

use crate::smtp::auth::cost::{self, Argon2Cost};
use crate::smtp::auth::{fresh_salt, hash_password_with_cost};
use crate::util::secret::Secret;

/// How many codes a set holds.
const COUNT: usize = 10;
/// With this many codes left or fewer, `epistle status` warns.
pub(crate) const LOW_RECOVERY_CODES: usize = 2;
/// The random bytes of a code: 80 bits.
const BYTES: usize = 10;
/// Characters between two dashes.
const GROUP: usize = 4;
/// The length of a written code.
pub(crate) const WRITTEN: usize = 19;

/// The password and the recovery code `candidate` ends with, when it ends with
/// the shape of one.
pub(crate) fn split_recovery_code(candidate: &str) -> Option<(&str, &str)> {
	let split = candidate.len().checked_sub(WRITTEN)?;
	let shaped = candidate.as_bytes()[split..]
		.iter()
		.enumerate()
		.all(|(at, byte)| {
			if at % (GROUP + 1) == GROUP {
				*byte == b'-'
			} else {
				matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'2'..=b'7')
			}
		});
	// Every byte of a shaped tail is ASCII, so it starts on a character.
	shaped.then(|| candidate.split_at(split))
}

/// The stored form of one set of codes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct RecoverySet {
	salt: String,
	memory_kib: u32,
	iterations: u32,
	parallelism: u32,
	/// The hashes of the codes not used yet.
	pub(super) codes: Vec<String>,
	/// How many codes of this set have been used.
	#[serde(default)]
	pub(super) used: u32,
}

impl RecoverySet {
	/// An empty set under a fresh salt at the cost in force.
	fn empty() -> std::io::Result<Self> {
		let cost = cost::current();
		Ok(Self {
			salt: BASE64.encode(fresh_salt().map_err(std::io::Error::other)?),
			memory_kib: cost.memory_kib,
			iterations: cost.iterations,
			parallelism: cost.parallelism,
			codes: Vec::with_capacity(COUNT),
			used: 0,
		})
	}

	/// The argon2id cost the file keeps for this set.
	fn cost(&self) -> Argon2Cost {
		Argon2Cost {
			memory_kib: self.memory_kib,
			iterations: self.iterations,
			parallelism: self.parallelism,
		}
	}

	/// Whether that cost is within the bounds of a password hash. A set outside
	/// them is never hashed with, so no code of it matches.
	pub(super) fn usable(&self) -> bool {
		self.cost().validate().is_ok()
	}

	/// The hash `code` has in this set, in any case of letters.
	fn hash(&self, code: &str) -> Option<String> {
		let salt: [u8; 16] = BASE64.decode(&self.salt).ok()?.try_into().ok()?;
		let cost = self.cost();
		cost.validate().ok()?;
		hash_password_with_cost(&code.to_ascii_lowercase(), cost, &salt).ok()
	}

	/// The stored hash `code` matches. Without a set the same work is done
	/// against an empty one, so the time does not say whether there are codes.
	pub(super) fn find(set: Option<&Self>, code: &str) -> Option<String> {
		let Some(set) = set else {
			let _ = Self::empty().ok()?.hash(code);
			return None;
		};
		let hash = set.hash(code)?;
		set.codes
			.iter()
			.any(|stored| crate::util::constant_time::eq(stored.as_bytes(), hash.as_bytes()))
			.then_some(hash)
	}
}

/// A new set: the codes to show once, and what is kept of them.
pub(crate) struct Issued {
	pub(super) codes: Vec<String>,
	pub(super) set: RecoverySet,
}

/// Draw a new set. It hashes ten codes, so it is slow on purpose.
pub(crate) fn issue() -> std::io::Result<Issued> {
	let mut set = RecoverySet::empty()?;
	let mut codes = Vec::with_capacity(COUNT);
	for _ in 0..COUNT {
		let code = random_code()?;
		let hash = set
			.hash(&code)
			.ok_or_else(|| std::io::Error::other("cannot hash a recovery code"))?;
		set.codes.push(hash);
		codes.push(code);
	}
	Ok(Issued { codes, set })
}

fn random_code() -> std::io::Result<String> {
	let mut bytes = Secret::new([0u8; BYTES]);
	ring::rand::SystemRandom::new()
		.fill(&mut bytes[..])
		.map_err(|_| std::io::Error::other("system CSPRNG unavailable"))?;
	let text = crate::totp::encode_base32(&bytes[..]).to_ascii_lowercase();
	let mut code = String::with_capacity(WRITTEN);
	for (at, character) in text.chars().enumerate() {
		if at > 0 && at % GROUP == 0 {
			code.push('-');
		}
		code.push(character);
	}
	Ok(code)
}

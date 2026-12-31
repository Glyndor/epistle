//! Newer releases of the server: the signed index the release workflow
//! publishes, the daily check of it and what the last check found. The server
//! only tells; it downloads and installs nothing.

use std::cmp::Ordering;

use base64::Engine;
use serde::{Deserialize, Serialize};

mod fetch;
mod package;
mod standing;
pub(crate) mod state;
pub(crate) mod task;

pub(crate) use fetch::{Source, check};
pub(crate) use package::upgrade_command;
pub(crate) use standing::standing;

/// The public half of the release signing key, as
/// `.github/release/ed25519-public-key.b64` holds it.
const RELEASE_KEY: &str = "HFv7vg5FCY7YyKUDbJhaQSfB9SboJGSblJtFbLmLHzM";

/// The largest release index that is read.
pub(crate) const MAX_BODY: usize = 256 * 1024;

/// The version of this server.
pub(crate) const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// One release as the index describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Release {
	/// `MAJOR.MINOR.PATCH`, with `-` and a label for a pre-release.
	pub(crate) version: String,
	/// The day it was published, `YYYY-MM-DD`.
	pub(crate) date: String,
	/// The same day in Unix seconds.
	pub(crate) released: u64,
	/// Whether it fixes a security problem.
	pub(crate) security: bool,
	/// A short public note.
	#[serde(default)]
	pub(crate) note: String,
}

/// The signed release index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Index {
	/// The latest version.
	pub(crate) latest: String,
	/// The day the index was made, `YYYY-MM-DD`.
	pub(crate) date: String,
	/// When the index was made, in Unix seconds. An index older than one
	/// already seen is refused.
	pub(crate) published: u64,
	/// Every release since the oldest supported one.
	pub(crate) releases: Vec<Release>,
}

/// A list older than this cannot say that no newer release exists: an old one
/// can be served again and again, with its signature still valid.
const LIST_TOO_OLD: u64 = 180 * 86_400;

impl Index {
	/// Whether the list is too old at `now` to say that nothing is newer.
	pub(crate) fn too_old(&self, now: u64) -> bool {
		now.saturating_sub(self.published) > LIST_TOO_OLD
	}
}

/// Why an answer of the index address is not taken. The previous one stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rejected {
	/// The signature is not one of the release key over these bytes.
	Signature,
	/// The answer is larger than an index may be.
	TooLarge,
	/// The bytes are signed and are not an index.
	Format,
	/// A version in the index does not parse.
	Version(String),
	/// The index is older than the one already seen.
	Replay,
}

impl std::fmt::Display for Rejected {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Rejected::Signature => write!(f, "the signature of the release index does not verify"),
			Rejected::TooLarge => write!(f, "the release index is too large"),
			Rejected::Format => write!(f, "the release index cannot be read"),
			Rejected::Version(version) => {
				write!(
					f,
					"the release index names a version {version:?} that does not parse"
				)
			}
			Rejected::Replay => write!(f, "the release index is older than one already seen"),
		}
	}
}

/// A version number, ordered as releases are: a pre-release comes before the
/// release of the same number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
	numbers: (u64, u64, u64),
	pre: Option<String>,
}

impl Version {
	/// `MAJOR.MINOR.PATCH` with an optional `-label`.
	pub(crate) fn parse(text: &str) -> Option<Version> {
		let (numbers, pre) = match text.split_once('-') {
			Some((numbers, pre)) => (numbers, Some(pre)),
			None => (text, None),
		};
		if pre.is_some_and(|pre| {
			pre.is_empty()
				|| !pre
					.bytes()
					.all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
		}) {
			return None;
		}
		let mut parts = numbers.split('.').map(|part| {
			part.bytes()
				.all(|byte| byte.is_ascii_digit())
				.then(|| part.parse::<u64>().ok())
				.flatten()
		});
		let numbers = (parts.next()??, parts.next()??, parts.next()??);
		parts.next().is_none().then(|| Version {
			numbers,
			pre: pre.map(str::to_string),
		})
	}

	/// Whether it is a release and not a pre-release.
	pub(crate) fn is_stable(&self) -> bool {
		self.pre.is_none()
	}
}

impl Ord for Version {
	fn cmp(&self, other: &Self) -> Ordering {
		self.numbers
			.cmp(&other.numbers)
			.then_with(|| match (&self.pre, &other.pre) {
				(None, None) => Ordering::Equal,
				(None, Some(_)) => Ordering::Greater,
				(Some(_), None) => Ordering::Less,
				(Some(a), Some(b)) => a.cmp(b),
			})
	}
}

impl PartialOrd for Version {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

/// The release signing key the binary carries. A constant that did not decode
/// would give an empty key, under which no signature verifies.
pub(crate) fn release_key() -> Vec<u8> {
	base64::engine::general_purpose::STANDARD_NO_PAD
		.decode(RELEASE_KEY)
		.unwrap_or_default()
}

/// The index in `body`, once `signature` is verified as one of `key` over
/// exactly those bytes and every version parses.
pub(crate) fn open(body: &[u8], signature: &[u8], key: &[u8]) -> Result<Index, Rejected> {
	if body.len() > MAX_BODY {
		return Err(Rejected::TooLarge);
	}
	ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
		.verify(body, signature)
		.map_err(|_| Rejected::Signature)?;
	let index: Index = serde_json::from_slice(body).map_err(|_| Rejected::Format)?;
	let versions = index.releases.iter().map(|release| &release.version);
	for version in std::iter::once(&index.latest).chain(versions) {
		if Version::parse(version).is_none() {
			return Err(Rejected::Version(version.chars().take(64).collect()));
		}
	}
	Ok(index)
}

#[cfg(test)]
pub(crate) mod tests;

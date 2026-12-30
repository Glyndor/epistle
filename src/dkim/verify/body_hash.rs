//! The canonical body of one message, hashed once per canonical form.

use ring::digest::{Digest, SHA256};

use crate::util::blocking::may_block;

use super::super::canon;
use super::super::signature::Canon;

/// What a signature asks of the body: the length of its canonical form, for
/// `l=`, and its SHA-256.
#[derive(Clone, Copy)]
pub(super) struct BodyHash {
	pub(super) length: usize,
	pub(super) digest: Digest,
}

/// The hashes of one message's body. Every signature of the message reads
/// them from here, so a large body is canonicalized and hashed at most twice
/// however many signatures it carries.
pub(super) struct BodyHashes<'a> {
	body: &'a [u8],
	simple: Option<BodyHash>,
	relaxed: Option<BodyHash>,
	#[cfg(test)]
	pub(super) computed: usize,
}

impl<'a> BodyHashes<'a> {
	pub(super) fn new(body: &'a [u8]) -> Self {
		Self {
			body,
			simple: None,
			relaxed: None,
			#[cfg(test)]
			computed: 0,
		}
	}

	/// The hash of the body in `form`, computed on first use.
	pub(super) fn of(&mut self, form: Canon) -> BodyHash {
		let body = self.body;
		let slot = match form {
			Canon::Simple => &mut self.simple,
			Canon::Relaxed => &mut self.relaxed,
		};
		*slot.get_or_insert_with(|| {
			#[cfg(test)]
			{
				self.computed += 1;
			}
			// Off the worker's other tasks: the body may be near the size
			// limit.
			may_block(|| {
				let canonical = canon::body(form, body);
				BodyHash {
					length: canonical.len(),
					digest: ring::digest::digest(&SHA256, &canonical),
				}
			})
		})
	}
}

#[cfg(test)]
#[path = "body_hash_tests.rs"]
mod tests;

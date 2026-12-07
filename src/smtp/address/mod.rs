//! Mailbox address validation (RFC 5321 section 4.1.2, strict subset).
//!
//! Quoted local parts and address literals are intentionally not accepted:
//! they are a recurring source of parser differentials and abuse, and real
//! mail rarely needs them. Strictness here is a feature.

use crate::domain::{DomainError, normalize};
use crate::util::validation::{MAX_ADDRESS, MAX_LOCAL_PART, is_atext};

/// A validated `local-part@domain` address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
	local_part: String,
	domain: String,
}

/// Why an address was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressError {
	/// The address exceeded the RFC 5321 §4.5.3.1.3 total length cap (254
	/// octets).
	TooLong,
	/// The address had no `@` to separate the local part from the domain.
	MissingAtSign,
	/// The local part was empty, overlong, contained a disallowed character,
	/// had consecutive dots, or was a quoted-string form (deliberately
	/// refused by this strict parser).
	InvalidLocalPart,
	/// The domain was empty, had no dot, contained an overlong label, a
	/// leading/trailing hyphen, an underscore, or an address-literal form
	/// (deliberately refused).
	InvalidDomain,
	/// The domain mixed scripts, or its Unicode skeleton reduced to an all-ASCII
	/// name (Unicode TR39): it was built to look like another address that
	/// this server does not control.
	ConfusableDomain,
}

impl Address {
	/// Parse and validate an address. The local part is lowercased: epistle
	/// never tells two spellings of one address apart, so the envelope, the
	/// queue, the logs and every lookup see the same string whatever case the
	/// sender typed. The stored `domain` is the lowercase
	/// ASCII A-label returned by [`crate::domain::normalize`]: two
	/// spellings of one internationalised domain land on the same key, and
	/// a Cyrillic look-alike of a Latin name is refused before it ever
	/// becomes a string the rest of the server can compare.
	pub fn parse(raw: &str) -> Result<Self, AddressError> {
		Self::parse_with(raw, MAX_LOCAL_PART)
	}

	/// Parse an envelope address received from another server, which this
	/// server writes back to the wire when the queue reuses it as sender or
	/// recipient. RFC 5321 section 4.5.3.1 sets what a receiver must accept,
	/// not a ceiling, so the local part may be longer than 64 octets; the
	/// whole address is still bounded by [`MAX_ADDRESS`]. Never use it for
	/// identities, submission or recipients typed by a client: those keep
	/// [`Address::parse`].
	pub(crate) fn parse_transport(raw: &str) -> Result<Self, AddressError> {
		Self::parse_with(raw, MAX_ADDRESS)
	}

	/// The body of [`Address::parse`] with the local-part ceiling as a
	/// parameter.
	fn parse_with(raw: &str, max_local_part: usize) -> Result<Self, AddressError> {
		if raw.len() > MAX_ADDRESS {
			return Err(AddressError::TooLong);
		}
		let (local_part, domain) = raw.rsplit_once('@').ok_or(AddressError::MissingAtSign)?;
		validate_local_part(local_part, max_local_part)?;
		let domain = normalize(domain).map_err(|err| match err {
			DomainError::Invalid => AddressError::InvalidDomain,
			DomainError::Confusable => AddressError::ConfusableDomain,
		})?;
		Ok(Address {
			local_part: local_part.to_lowercase(),
			domain,
		})
	}

	/// The lowercase local part.
	pub fn local_part(&self) -> &str {
		&self.local_part
	}

	/// The lowercase A-label of the domain.
	pub fn domain(&self) -> &str {
		&self.domain
	}
}

impl std::fmt::Display for Address {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}@{}", self.local_part, self.domain)
	}
}

/// Dot-string per RFC 5321: atoms separated by single dots. Each atom is
/// `atext` ([`crate::util::validation::ATEXT`]) and, under SMTPUTF8
/// (RFC 6531), any non-control non-ASCII character.
fn validate_local_part(local_part: &str, max: usize) -> Result<(), AddressError> {
	if local_part.is_empty() || local_part.len() > max {
		return Err(AddressError::InvalidLocalPart);
	}
	for atom in local_part.split('.') {
		if atom.is_empty() || !atom.chars().all(is_atext) {
			return Err(AddressError::InvalidLocalPart);
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests;

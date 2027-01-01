//! Who a submission is for, counted while the list is read.

use std::collections::HashSet;

use serde_json::Value;

use super::Refusal;
use super::objects;

/// The recipients of a submission: the `rcptTo` of its envelope or, without
/// one, the addresses of the message's own headers. A list longer than `max`
/// is refused as soon as it is, whatever its length.
pub(super) fn named(
	envelope: Option<&Value>,
	headers: &str,
	max: usize,
) -> Result<Vec<String>, Refusal> {
	match envelope
		.and_then(|e| e.get("rcptTo"))
		.and_then(Value::as_array)
	{
		Some(list) => {
			let named = || {
				list.iter()
					.filter_map(|r| r.get("email").and_then(Value::as_str))
			};
			let count = named().count();
			if count > max {
				return Err(too_many(count, max));
			}
			Ok(named().map(str::to_string).collect())
		}
		// RFC 8621 section 7.5: without an envelope, the deduplicated set
		// of addresses in To, Cc and Bcc. Nothing else: Resent-* fields
		// left on a stored message name who received an earlier copy,
		// and sending to them would mail people the author never listed.
		None => {
			let mut recipients = Vec::new();
			let mut seen = HashSet::new();
			for address in ["to", "cc", "bcc"]
				.into_iter()
				.filter_map(|name| objects::header_value(headers, name))
				.flat_map(|value| objects::header_emails(&value))
			{
				if !seen.insert(mailbox_key(&address)) {
					continue;
				}
				recipients.push(address);
				if recipients.len() > max {
					return Err(too_many(recipients.len(), max));
				}
			}
			Ok(recipients)
		}
	}
}

/// What makes two addresses one mailbox: the domain is compared without case,
/// the local part exactly (RFC 5321 section 2.4).
fn mailbox_key(address: &str) -> String {
	match address.rsplit_once('@') {
		Some((local, domain)) => format!("{local}@{}", domain.to_ascii_lowercase()),
		None => address.to_string(),
	}
}

/// RFC 9422 section 4: the same limit the SMTP sessions announce.
fn too_many(count: usize, max: usize) -> Refusal {
	Refusal {
		kind: "tooManyRecipients",
		description: Some(format!("too many recipients ({count} > {max})")),
		property: None,
	}
}

#[cfg(test)]
mod tests;

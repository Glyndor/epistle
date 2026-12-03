//! What every submission path (SMTP after AUTH, `POST /api/v1/send`, JMAP
//! `EmailSubmission/set`) does with the class before the message is handed
//! on: decide it, strip the client's header, and apply the marketing rules.

use std::path::Path;

use super::MailClass;
use super::class::{ClassSources, resolve};
use super::marketing::{self, MarketingRefusal};
use crate::smtp::directory::Directory;
use crate::smtp::identification::{self, Policy};
use crate::smtp::session::AcceptedMessage;

/// A submission ready to hand on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
	/// The class granted.
	pub class: MailClass,
	/// Recipients dropped because they are on a suppression list (marketing
	/// only), in the order they were given.
	pub suppressed: Vec<String>,
}

/// Decide the class of `message` from `sources`, remove the client's class
/// header, write the identification headers `policy` asks for, and for
/// `marketing` refuse a message without a one-click unsubscribe, mark it
/// `Precedence: bulk`, and drop the recipients on the global suppression
/// list or on the sender's under `data_dir`.
///
/// The identification headers land here, after the class is known and
/// before the message is DKIM-signed, so the same fields are written on
/// every path and end up inside the signature. `directory` is the live
/// directory, which knows which senders speak for a list.
pub fn prepare(
	message: &mut AcceptedMessage,
	sources: ClassSources,
	data_dir: Option<&Path>,
	policy: &Policy,
	directory: Option<&Directory>,
) -> Result<Prepared, MarketingRefusal> {
	identification::reject_ambiguous_headers(&message.data)?;
	if crate::util::header_block::has_unframed_byte(&message.data) {
		return Err(MarketingRefusal::AmbiguousLineFraming);
	}
	if let std::borrow::Cow::Owned(normalized) =
		crate::util::header_block::outbound_crlf(&message.data)
	{
		// I validate the transmitted form too: normalization can expose a
		// body identity that a malformed field swallowed in the LF form.
		identification::reject_ambiguous_headers(&normalized)?;
		message.data = normalized;
	}
	let class = resolve(sources, &mut message.data);
	identification::apply(message, class, policy, directory)?;
	let mut suppressed = Vec::new();
	if class == MailClass::Marketing {
		marketing::check(&message.data)?;
		marketing::mark_bulk(&mut message.data);
		if let Some(dir) = data_dir {
			let unavailable = |error: std::io::Error| {
				tracing::warn!(%error, "cannot check the suppression lists of a submission");
				MarketingRefusal::SuppressionUnavailable
			};
			let list = crate::queue::SuppressionList::open(dir).map_err(unavailable)?;
			// The lists are keyed by sender. The envelope sender is one, and a
			// submitter may choose it among the addresses it owns, so the
			// addresses the message is written under are asked as well.
			let mut senders = vec![message.reverse_path.clone()];
			for author in crate::dmarc::author::all_addresses(&message.data) {
				if !senders.contains(&author) {
					senders.push(author);
				}
			}
			// An entry past its lifetime stops blocking. A clock that is ahead
			// only lets a recipient through early, which costs a bounce and
			// loses nothing, so the wall clock is enough here.
			let now = crate::storage::delivery_log::now_epoch();
			// A list that cannot be checked refuses the submission as a
			// temporary failure: no recipient is passed on unchecked.
			let mut blocked = Vec::new();
			for recipient in &message.recipients {
				let found = list
					.try_is_blocked_for(&senders, recipient, now)
					.map_err(unavailable)?;
				if found {
					blocked.push(recipient.clone());
				}
			}
			message
				.recipients
				.retain(|recipient| !blocked.contains(recipient));
			suppressed = blocked;
		}
	}
	Ok(Prepared { class, suppressed })
}

#[cfg(test)]
mod tests;

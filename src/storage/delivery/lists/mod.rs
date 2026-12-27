//! Which accounts a message reaches and which list each copy belongs to.
//!
//! The `List-*` headers (RFC 2369) identify the list a message was posted
//! to, so they belong to the delivery and not to the message: two lists in
//! one envelope keep their own identity, and a recipient addressed
//! directly takes none.
//!
//! An account gets one copy of a message. When it is a member of several
//! lists that the same envelope names, that copy carries the headers of the
//! first of them in the order of the envelope recipients, and none of the
//! others; when it is also addressed directly, the direct address wins
//! whichever comes first, and the copy is the message as it came.
//!
//! The copy owns the `List-*` fields it carries. A submission from a list
//! address already carries the block [`crate::smtp::identification::apply`]
//! writes, and prepending the same block again gave a member two `List-Id`,
//! two `List-Post` and two `List-Unsubscribe` from a message the client never
//! touched. So `List-Id` and `List-Post`, which say what the list is, replace
//! whatever the message carried, and `List-Unsubscribe` is the list's own
//! `mailto` only when the message carries none: a one-click URL the sender
//! published is the one that stays, the policy the submission path applies
//! (RFC 8058). Inbound mail to a list never went through that pass, so the
//! unsubscribe fields a sender wrote twice are deduplicated first, the first
//! copy of each name winning.

use std::collections::BTreeMap;

use crate::smtp::address::Address;
use crate::smtp::directory::Directory;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::SinkError;
use crate::smtp::trace;

/// The two fields a copy may keep from the message: what the sender published
/// to leave the list, and how to tell the server to do it.
const UNSUBSCRIBE_FIELDS: &[&str] = &["list-unsubscribe", "list-unsubscribe-post"];

/// What a list contributes to the copy of one of its members: the fields that
/// say what the list is, and the way to leave it, each with its trailing CRLF.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ListBlock {
	identity: String,
	unsubscribe: Option<String>,
}

impl ListBlock {
	/// The block of a list address, or `None` when it is not a list.
	fn of(directory: &Directory, address: &str) -> Option<Self> {
		Some(Self {
			identity: directory.list_identity(address)?,
			unsubscribe: directory.list_unsubscribe(address),
		})
	}
}

/// What reaches one account: the address its copy is delivered as (the
/// first one when several recipients reach it), the `List-*` headers of the
/// list its delivery belongs to, when that delivery went through one, the
/// aliases the envelope named that lead to it, in the order of the envelope
/// and once each, and the envelope recipients that reach it, spelled as the
/// envelope spelled them.
#[derive(Debug)]
pub(super) struct Reach {
	pub(super) delivered_to: String,
	pub(super) list: Option<ListBlock>,
	pub(super) aliases: Vec<String>,
	pub(super) envelope: Vec<String>,
}

/// The accounts a message reaches, each with what reaches it.
pub(super) type Recipients = BTreeMap<String, Reach>;

/// Resolve recipients to their distinct accounts. A multi-target alias fans
/// out to every member account, as the member's own address. The session
/// already rejected unresolvable recipients; hitting one here is a logic
/// error and fails the whole delivery (fail closed, client retries).
pub(super) fn accounts_for(
	directory: &Directory,
	message: &AcceptedMessage,
) -> Result<Recipients, SinkError> {
	let mut accounts: Recipients = BTreeMap::new();
	for recipient in &message.recipients {
		let address = Address::parse(recipient)
			.map_err(|_| SinkError::Unavailable(format!("unparseable recipient {recipient}")))?;
		let finals = directory.final_recipients(&address).ok_or_else(|| {
			directory.unresolved(
				&address,
				format!("recipient {recipient} no longer resolves to an account"),
			)
		})?;
		// The list identity belongs to the delivery, not to the message: a
		// recipient that reaches an account through a list carries that
		// list's headers, and a recipient addressed to the account itself
		// carries none. The account keeps the first one it reaches: an
		// existing slot is never given a second list.
		let list = ListBlock::of(directory, &address.to_string());
		let alias = directory.alias_address(&address);
		for (account, delivered_to) in finals {
			let reach = accounts.entry(account).or_insert_with(|| Reach {
				delivered_to,
				list: list.clone(),
				aliases: Vec::new(),
				envelope: Vec::new(),
			});
			// A copy addressed to the account itself is not a list post, so
			// it keeps the plain message whatever else reached it, before
			// or after the list in the envelope.
			if reach.list.is_some() && list.is_none() {
				reach.list = None;
			}
			if let Some(alias) = &alias
				&& !reach.aliases.contains(alias)
			{
				reach.aliases.push(alias.clone());
			}
			// The envelope spelling is what a Sieve script and a refusal name:
			// a `postmaster` routed to another domain keeps the address it was
			// sent to, and so does an alias reached through a domain alias.
			if !reach.envelope.contains(recipient) {
				reach.envelope.push(recipient.clone());
			}
		}
	}
	Ok(accounts)
}

/// The copies of a message that carry a list's `List-*` headers, built once
/// per distinct list however many members the list has. A copy is the
/// headers followed by the body, so building one per member would copy the
/// whole message once for each of them.
pub(super) struct ListedCopies<'a> {
	message: &'a AcceptedMessage,
	built: BTreeMap<ListBlock, AcceptedMessage>,
	/// How many copies were built, for the test that pins one per list.
	#[cfg(test)]
	builds: usize,
}

impl<'a> ListedCopies<'a> {
	pub(super) fn new(message: &'a AcceptedMessage) -> Self {
		Self {
			message,
			built: BTreeMap::new(),
			#[cfg(test)]
			builds: 0,
		}
	}

	/// The message a recipient's copy is made from: the message as it came
	/// when the delivery did not go through a list, and otherwise the
	/// message with that list's fields resolved on it.
	pub(super) fn for_list(&mut self, list: Option<&ListBlock>) -> &AcceptedMessage {
		let Some(list) = list else {
			return self.message;
		};
		if !self.built.contains_key(list) {
			#[cfg(test)]
			{
				self.builds += 1;
			}
			self.built
				.insert(list.clone(), listed_message(self.message, list));
		}
		&self.built[list]
	}
}

/// The message with a list's `List-*` fields resolved on it. Every field is
/// named so that a field added to [`AcceptedMessage`] fails to compile here
/// instead of being dropped.
fn listed_message(message: &AcceptedMessage, list: &ListBlock) -> AcceptedMessage {
	let mut data = message.data.clone();
	// What the list is, is the list's to say: whatever the message carried for
	// these two is replaced rather than repeated.
	trace::strip_headers_in_place(&mut data, &["list-id", "list-post"]);
	trace::keep_first_of_each_in_place(&mut data, UNSUBSCRIBE_FIELDS);
	let mut lines = list.identity.clone();
	if trace::header_values(&data, "list-unsubscribe").is_empty()
		&& let Some(unsubscribe) = &list.unsubscribe
	{
		lines.push_str(unsubscribe);
		// RFC 8058 posts to an `https` URL and the `mailto` just written is
		// not one, so a post left behind names something the message does not
		// carry.
		trace::strip_headers_in_place(&mut data, &["list-unsubscribe-post"]);
	}
	trace::prepend_header_block(&mut data, &lines);
	AcceptedMessage {
		reverse_path: message.reverse_path.clone(),
		recipients: message.recipients.clone(),
		data,
		require_tls: message.require_tls,
		mailbox: message.mailbox.clone(),
		tlsrpt_verified: message.tlsrpt_verified,
		sender_verified: message.sender_verified,
		no_dsn: message.no_dsn.clone(),
	}
}

#[cfg(test)]
mod tests;

//! The policies about recipients that mail submitted over the API is held to,
//! the same ones SMTP submission applies at `RCPT TO` (`POST /api/v1/send`,
//! JMAP `EmailSubmission/set`): who the account may write to, and who accepts
//! the sender.

use std::sync::Arc;

use super::ApiState;
use crate::antispam::scopes::Scopes;
use crate::smtp::address::Address;

impl ApiState {
	/// Hold the accounts to the `deny_recipients` lists of `scopes`, the ones
	/// the SMTP listeners use. Must be set before the state is shared; without
	/// it only the lists of the account itself apply.
	pub fn with_scopes(mut self, scopes: Arc<Scopes>) -> Self {
		if let Some(inner) = Arc::get_mut(&mut self.inner) {
			inner.scopes = Some(scopes);
		}
		self
	}

	/// The first of `recipients` that `account` may not write to: one its own
	/// `allow_to` and `deny_to` lists refuse, or one a `deny_recipients` list
	/// of its scopes names, either as written or as an address it reaches (a
	/// member of an alias, the base of a sub-address). `None` when every
	/// recipient is admitted, or no directory is attached.
	pub fn refused_recipient<'a>(
		&self,
		account: &str,
		recipients: &'a [String],
	) -> Option<&'a str> {
		let directory = self.directory_snapshot()?;
		if let Some(refused) = directory.refused_recipient(account, recipients) {
			return Some(refused);
		}
		let scopes = self.inner.scopes.as_deref()?;
		let own = directory.addresses_for(account);
		recipients.iter().map(String::as_str).find(|recipient| {
			let destinations = match Address::parse(recipient) {
				Ok(address) => directory.policy_destinations(&address),
				Err(_) => vec![recipient.to_string()],
			};
			scopes.refuses_destinations(account, &own, &destinations)
		})
	}

	/// The first of `recipients` whose lists refuse `sender`, the envelope
	/// sender of a message an account of this server submits: the
	/// `allow_from` and `deny_from` lists of the account it is addressed to,
	/// or of the alias and its members. `None` when every recipient accepts
	/// the sender, or no directory is attached. The sender is the account's
	/// own, signed in, so no proof of it is asked for.
	pub fn recipient_refusing_sender<'a>(
		&self,
		sender: &str,
		recipients: &'a [String],
	) -> Option<&'a str> {
		let directory = self.directory_snapshot()?;
		recipients.iter().map(String::as_str).find(|recipient| {
			let Ok(address) = Address::parse(recipient) else {
				return false;
			};
			let resolution = directory.resolve(&address);
			directory
				.inbound_rules(&address, &resolution)
				.iter()
				.any(|rules| rules.refuses_sender(sender))
		})
	}
}

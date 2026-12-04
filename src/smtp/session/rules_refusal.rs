//! The refusals the per address rules make at `RCPT TO`: a recipient the
//! authenticated account may not write to, and a sender the recipient does
//! not accept. Both are permanent `550 5.7.1` replies sent before any data, so
//! nothing is stored and no bounce goes to a forged sender.
//!
//! What cannot be known here, whether the sender passed SPF or DKIM, is
//! decided at the end of the message by the server, with the same reply (see
//! `Server::sender_unverified`).

use super::{Address, Reply, Resolution, Session};

impl Session {
	/// The refusal for `recipient`, which `resolution` found, when a rule says
	/// so.
	///
	/// An authenticated account is judged first by its own rules: a `deny_to`
	/// entry naming the recipient, or an `allow_to` list that does not, refuses
	/// it, and the reply names the recipient. Then the rules of the account or
	/// alias the recipient names judge the envelope sender, a local one
	/// included: a `deny_from` entry naming it, or an `allow_from` list that
	/// does not, refuses it. The null reverse path names nobody, so a
	/// non-empty `allow_from` refuses it.
	///
	/// What the recipient check answers for itself comes first: an address
	/// that does not exist, and a relay nobody may use.
	pub(super) fn rules_refusal(
		&self,
		recipient: &Address,
		resolution: &Resolution,
	) -> Option<Reply> {
		let sender = self.envelope_sender()?;
		match (resolution, self.authenticated.is_some()) {
			(Resolution::UnknownUser, _) | (Resolution::NotLocal, false) => return None,
			_ => {}
		}
		if let Some(account) = self.authenticated.as_deref()
			&& self.directory.account_rules(account).is_some_and(|rules| {
				rules.refuses_recipient_reaching(
					&recipient.to_string(),
					&self.directory.policy_destinations(recipient),
				)
			}) {
			tracing::info!(
				account = %crate::log_id::account(account),
				recipient_domain = %recipient.domain(),
				"refused at RCPT: the account may not write to this recipient"
			);
			return Some(Reply::single(
				550,
				&format!("5.7.1 sending to {recipient} is not allowed for this account"),
			));
		}
		if self
			.directory
			.inbound_rules(recipient, resolution)
			.iter()
			.any(|rules| rules.refuses_sender(sender))
		{
			match resolution {
				Resolution::Account(account) => tracing::info!(
					account = %crate::log_id::account(account),
					"refused at RCPT: the recipient does not accept this sender"
				),
				_ => tracing::info!(
					"refused at RCPT: the alias or a member does not accept this sender"
				),
			}
			return Some(Reply::single(
				550,
				"5.7.1 sender not accepted for this recipient",
			));
		}
		None
	}
}

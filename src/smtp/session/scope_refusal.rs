//! The refusals the antispam scopes' sender lists make at `RCPT TO`: a
//! sender a list denies, and a recipient an account may not write to. Both
//! are permanent `550 5.7.1` replies sent before any data, so nothing is
//! stored and no bounce goes to a forged sender.

use super::{Address, Reply, Resolution, Session, State};

impl Session {
	/// The reverse path of the open transaction.
	pub(super) fn envelope_sender(&self) -> Option<&str> {
		match &self.state {
			State::ReceivingRecipients { reverse_path, .. }
			| State::ReceivingData { reverse_path, .. } => Some(reverse_path),
			_ => None,
		}
	}

	/// The refusal for `recipient`, which `resolution` found, when a sender
	/// list of the scopes in reach says so.
	///
	/// A client that has not authenticated is judged by the lists of the
	/// recipient it writes to: a deny entry naming its envelope sender
	/// refuses it, and for an alias the scopes of each member's own domain
	/// count besides those of the alias. An authenticated account is judged by
	/// the lists of its own scopes: a `deny_recipients` entry naming the
	/// recipient refuses it, and so does one naming an address the recipient
	/// reaches (a member of an alias, the base of a sub-address). The null
	/// reverse path matches no entry.
	pub(super) fn scope_refusal(
		&self,
		recipient: &Address,
		resolution: &Resolution,
	) -> Option<Reply> {
		let scopes = self.policy.scopes()?;
		let sender = self.envelope_sender()?;
		// What the recipient check answers for itself comes first: an
		// address that does not exist, and a relay nobody may use.
		match (resolution, self.authenticated.is_some()) {
			(Resolution::UnknownUser, _) | (Resolution::NotLocal, false) => return None,
			_ => {}
		}
		match self.authenticated.as_deref() {
			None => self
				.directory
				.scope_targets(recipient, resolution)
				.iter()
				.any(|target| scopes.refuses_sender(sender, target))
				.then(|| {
					tracing::info!(
						recipient = %recipient_pseudonym(recipient, resolution),
						"refused at RCPT: the sender is on a deny list"
					);
					Reply::single(550, "5.7.1 sender not accepted for this recipient")
				}),
			Some(account) => scopes
				.refuses_destinations(
					account,
					&self.directory.addresses_for(account),
					&self.directory.policy_destinations(recipient),
				)
				.then(|| {
					tracing::info!(
						recipient = %recipient_pseudonym(recipient, resolution),
						account = %crate::log_id::account(account),
						"refused at RCPT: the recipient is on a deny list"
					);
					Reply::single(550, "5.7.1 sending to this recipient is not allowed")
				}),
		}
	}
}

/// The pseudonym of the account `recipient` resolves to, or of the address
/// itself when it resolves to no account, so a log line never names a local
/// mailbox in clear.
fn recipient_pseudonym(recipient: &Address, resolution: &Resolution) -> String {
	match resolution {
		Resolution::Account(account) => crate::log_id::account(account),
		_ => crate::log_id::account(&recipient.to_string()),
	}
}

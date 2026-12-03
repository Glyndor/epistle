//! The per address rules as the directory holds them: which rule sets judge
//! the mail addressed to a recipient, and which judge what an account sends.

use super::{Directory, Resolution};
use crate::address_rules::{AddressRules, Compiled};
use crate::smtp::address::Address;
use crate::util::address::normalize;

impl Directory {
	/// Attach the rules of the accounts (by account name) and of the
	/// multi-target aliases (by alias address). Accounts and aliases that have
	/// none are not listed, and an address with no rules allows everything.
	pub fn with_rules(
		mut self,
		accounts: impl IntoIterator<Item = (String, AddressRules)>,
		aliases: impl IntoIterator<Item = (String, AddressRules)>,
	) -> Self {
		self.account_rules = accounts
			.into_iter()
			.map(|(name, rules)| (name.to_ascii_lowercase(), rules.compile()))
			.collect();
		self.alias_rules = aliases
			.into_iter()
			.map(|(address, rules)| (normalize(&address), rules.compile()))
			.collect();
		self
	}

	/// The rules of `account`, when it has any.
	pub fn account_rules(&self, account: &str) -> Option<&Compiled> {
		self.account_rules.get(&account.to_ascii_lowercase())
	}

	/// The first of `recipients` that the rules of `account` forbid it to
	/// write to, for the paths that submit a message without an SMTP session
	/// (`POST /api/v1/send`, JMAP `EmailSubmission/set`). `None` when the
	/// account has no rules or every recipient is admitted.
	pub fn refused_recipient<'a>(
		&self,
		account: &str,
		recipients: &'a [String],
	) -> Option<&'a str> {
		let rules = self.account_rules(account)?;
		recipients.iter().map(String::as_str).find(|recipient| {
			let destinations = match Address::parse(recipient) {
				Ok(address) => self.policy_destinations(&address),
				Err(_) => vec![(*recipient).to_string()],
			};
			rules.refuses_recipient_reaching(recipient, &destinations)
		})
	}

	/// The rule sets that judge mail addressed to `recipient`, which
	/// `resolution` found: the rules of the account it delivers to, or for a
	/// multi-target alias the rules of the alias and then those of every
	/// member that receives. Mail is refused when any of them refuses it, so
	/// an alias with rules of its own applies them besides the members'.
	pub fn inbound_rules(&self, recipient: &Address, resolution: &Resolution) -> Vec<&Compiled> {
		match resolution {
			Resolution::Account(account) => self.account_rules(account).into_iter().collect(),
			Resolution::Alias(members) => {
				let alias = self
					.alias_address(recipient)
					.and_then(|address| self.alias_rules.get(&address));
				alias
					.into_iter()
					.chain(
						members
							.iter()
							.filter_map(|member| self.account_rules(member)),
					)
					.collect()
			}
			Resolution::NotLocal | Resolution::UnknownUser => Vec::new(),
		}
	}
}

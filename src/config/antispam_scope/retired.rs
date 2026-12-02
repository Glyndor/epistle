//! The two lists of an account scope that `epistle account deny-from` and
//! `epistle account deny-to` replace.
//!
//! `senders.deny` and `senders.deny_recipients` of an `[[antispam_scope]]
//! account = "NAME"` entry name the same entries as the `deny_from` and
//! `deny_to` lists of a dynamic account, which live in the account state and
//! are edited with commands. The configuration file is the operator's, so the
//! keys are not edited or migrated for them: they are still read, with the
//! effect they have always had, and `epistle config-check` names the command
//! that replaces each. The entries of a domain, tenant or server scope are not
//! retired, and neither are those of a static account, which has no lists of
//! its own: the keys are the only way to set them.
//!
//! The two are not the same in one respect. `senders.deny` refuses only mail
//! that comes from outside, so an account of this server that signed in is not
//! refused by it; `deny_from` applies to every sender, as every list of an
//! account does. `deny_recipients` and `deny_to` act alike.

use super::SenderLists;
use crate::config::Config;

impl Config {
	/// The account scopes that use a retired list, with the name of the
	/// account: those of an account that is not a static one of the
	/// configuration file.
	fn retired_scopes(&self) -> impl Iterator<Item = (&str, &SenderLists)> {
		self.antispam_scopes.iter().filter_map(|scope| {
			let account = scope.account.as_deref()?;
			let used = !scope.senders.deny.is_empty() || !scope.senders.deny_recipients.is_empty();
			let fixed = self
				.accounts
				.iter()
				.any(|fixed| fixed.name.eq_ignore_ascii_case(account));
			(used && !fixed).then_some((account, &scope.senders))
		})
	}

	/// How many account scopes still use `senders.deny` and how many
	/// `senders.deny_recipients`, as `(deny, deny_recipients)`. Counts only:
	/// the numbers go to the log, which never names an account.
	pub fn retired_account_lists(&self) -> (usize, usize) {
		self.retired_scopes()
			.fold((0, 0), |(deny, recipients), (_, lists)| {
				(
					deny + usize::from(!lists.deny.is_empty()),
					recipients + usize::from(!lists.deny_recipients.is_empty()),
				)
			})
	}

	/// One advisory per account scope that uses a retired list, naming the
	/// command that sets the same entries in the account. `epistle
	/// config-check` prints them; the configuration file, which is the
	/// operator's, is not changed.
	pub fn retired_list_warnings(&self) -> Vec<String> {
		let mut warnings = Vec::new();
		for (account, lists) in self.retired_scopes() {
			if !lists.deny.is_empty() {
				warnings.push(format!(
					"[[antispam_scope]] account = \"{account}\": senders.deny is retired and still \
					 applies; `epistle account deny-from {account} ENTRY...` takes the same entries \
					 and, unlike the key, also refuses accounts of this server that sign in. The key \
					 can be removed from the file once the list is set"
				));
			}
			if !lists.deny_recipients.is_empty() {
				warnings.push(format!(
					"[[antispam_scope]] account = \"{account}\": senders.deny_recipients is retired \
					 and still applies; `epistle account deny-to {account} ENTRY...` sets the same \
					 list in the account, and the key can then be removed from the file"
				));
			}
		}
		warnings
	}
}

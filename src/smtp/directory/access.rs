//! Which accounts are switched off and which protocols an account may use.

use std::collections::HashSet;

use super::Directory;
use crate::config::Protocol;
use crate::directory_store::AccountId;

/// What a session holds from its sign-in, read from the directory that
/// admitted it: the identifier of its account, the credential mark of the
/// account at that moment and the protocol it signed in through.
/// [`Directory::session_is_current`] compares it with the directory that is
/// live now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedIn {
	id: Option<AccountId>,
	mark: Option<u64>,
	protocol: Protocol,
	/// The number of the app password the session signed in with, `None` for
	/// the primary password.
	app: Option<u64>,
}

impl Directory {
	/// Mark a set of accounts as administratively disabled. While disabled,
	/// the account still owns its mailboxes and is visible to management
	/// tooling, but authentication rejects every password attempt before any
	/// hashing. Names are lowercased so the check matches `credentials()`
	/// (which also lowercases the bare-login path).
	pub fn with_disabled(mut self, names: impl IntoIterator<Item = String>) -> Self {
		self.disabled = names.into_iter().map(|n| n.to_ascii_lowercase()).collect();
		self
	}

	/// Whether `account` is administratively disabled.
	pub fn is_disabled(&self, account: &str) -> bool {
		self.disabled.contains(&account.to_ascii_lowercase())
	}

	/// Mark the accounts whose credentials were reset and are not yet
	/// replaced. Like a disabled account, such an account keeps its mail and
	/// signs in nowhere; names are lowercased for the same reason.
	pub fn with_credential_reset(mut self, names: impl IntoIterator<Item = String>) -> Self {
		self.credential_reset = names.into_iter().map(|n| n.to_ascii_lowercase()).collect();
		self
	}

	/// Whether `account` waits for the credentials a reset asked for.
	pub fn awaits_credential_reset(&self, account: &str) -> bool {
		self.credential_reset
			.contains(&account.to_ascii_lowercase())
	}

	/// Whether `account` may act at all: it is not administratively disabled
	/// and does not wait for a credential reset. Sign-in refuses an account
	/// for which this is `false` ([`Directory::admit_login`]), and a session
	/// that signed in before the change asks again before each command, so
	/// disabling or resetting an account also ends the sessions it has open.
	pub fn account_is_live(&self, account: &str) -> bool {
		let account = account.to_ascii_lowercase();
		!self.disabled.contains(&account) && !self.credential_reset.contains(&account)
	}

	/// The identifier `account` holds, `None` for an account without one (an
	/// account of an external directory). A sign-in keeps it, read from the
	/// directory that checked the credential. Accounts from SQL or LDAP carry
	/// no identifier, so removing one is noticed at the next sign-in, not by
	/// this check.
	pub(crate) fn account_id(&self, account: &str) -> Option<crate::directory_store::AccountId> {
		self.account_ids.get(&account.to_ascii_lowercase()).copied()
	}

	/// What `account` holds now, read for a sign-in through `protocol`.
	pub fn signed_in(&self, account: &str, protocol: Protocol) -> SignedIn {
		SignedIn {
			id: self.account_id(account),
			mark: self.credential_mark(account),
			protocol,
			app: None,
		}
	}

	/// [`Directory::signed_in`] for a sign-in that named the app password
	/// `label` (`None` for the primary password). A label that matches no app
	/// password of the account gets the number 0, which no app password holds,
	/// so the session ends at its first check.
	pub fn signed_in_with(
		&self,
		account: &str,
		protocol: Protocol,
		label: Option<&str>,
	) -> SignedIn {
		let mut signed = self.signed_in(account, protocol);
		signed.app = label.map(|label| self.app_password_number(account, label).unwrap_or(0));
		signed
	}

	/// The number of the app password `label` of `account`, if it has one.
	pub fn app_password_number(&self, account: &str, label: &str) -> Option<u64> {
		self.app_passwords
			.get(&account.to_ascii_lowercase())?
			.iter()
			.find(|app| app.label == label)
			.map(crate::directory_store::AppPassword::current_number)
	}

	/// Whether `account` still holds an app password with `number` that opens
	/// `protocol`.
	fn app_password_opens(&self, account: &str, number: u64, protocol: Protocol) -> bool {
		self.app_passwords
			.get(&account.to_ascii_lowercase())
			.is_some_and(|apps| {
				apps.iter()
					.any(|app| app.current_number() == number && app.opens(protocol))
			})
	}

	/// Whether a session that signed in as `account` may go on: the account is
	/// live, is still the one that signed in, holds the credential mark it had
	/// (a password or second-factor change, a sign-out and the removal of an
	/// account of an external directory all move it) and still may use the
	/// protocol it signed in through. Every protocol that keeps a session asks
	/// this against the current directory.
	pub fn session_is_current(&self, account: &str, signed_in: SignedIn) -> bool {
		self.account_is_live(account)
			&& self.holds_identity(account, signed_in.id)
			&& self.credential_mark(account) == signed_in.mark
			&& self.is_protocol_allowed(account, signed_in.protocol)
			&& signed_in
				.app
				.is_none_or(|number| self.app_password_opens(account, number, signed_in.protocol))
	}

	/// The credential mark of `account`, `None` when it does not exist. It is
	/// read from memory, so a check costs no disk read.
	pub fn credential_mark(&self, account: &str) -> Option<u64> {
		self.credential_marks
			.get(&account.to_ascii_lowercase())
			.copied()
	}

	/// Attach the credential mark of each account, as `(account, mark)`.
	pub fn with_credential_marks(mut self, marks: impl IntoIterator<Item = (String, u64)>) -> Self {
		self.credential_marks = marks
			.into_iter()
			.map(|(account, mark)| (account.to_ascii_lowercase(), mark))
			.collect();
		self
	}

	/// Attach the per-account protocol allowlist (account name → set of
	/// protocols the account may authenticate through). Account names are
	/// lowercased to match `credentials()`. An absent entry is
	/// "every protocol authenticates" (the default for accounts that never
	/// opted into the restriction); an empty set is "no protocol
	/// authenticates" — the account owns its mailboxes but cannot sign in
	/// anywhere.
	pub fn with_allowed_protocols(
		mut self,
		entries: impl IntoIterator<Item = (String, Vec<crate::config::Protocol>)>,
	) -> Self {
		self.allowed_protocols = entries
			.into_iter()
			.map(|(name, protocols)| {
				(
					name.to_ascii_lowercase(),
					protocols.into_iter().collect::<HashSet<_>>(),
				)
			})
			.collect();
		self
	}

	/// Whether `account` may authenticate through `protocol`. An account with
	/// no allowlist is admitted everywhere; a stored set decides otherwise.
	/// `submission` in that set covers the three SMTP listeners, `smtp` and
	/// `submissions` only their own.
	pub fn is_protocol_allowed(&self, account: &str, protocol: Protocol) -> bool {
		self.allowed_protocols
			.get(&account.to_ascii_lowercase())
			.is_none_or(|set| {
				set.contains(&protocol)
					|| (matches!(protocol, Protocol::Smtp | Protocol::Submissions)
						&& set.contains(&Protocol::Submission))
			})
	}
}

//! The recipients an account may not write to, asked the same way by SMTP
//! submission, `POST /api/v1/send` and JMAP `EmailSubmission/set`.

use super::{Scopes, Target};

impl Scopes {
	/// Whether the account `account`, which owns `own_addresses`, may not
	/// write to any of `destinations`: a `deny_recipients` entry of a scope in
	/// reach of one of its domains names one of them. The caller gives every
	/// address the mail can reach (see `Directory::policy_destinations`), so a
	/// recipient is refused whichever way it was written.
	///
	/// The scopes of the account's own domains are read from `own_addresses`:
	/// the envelope sender is the client's to write and decides nothing here.
	pub fn refuses_destinations(
		&self,
		account: &str,
		own_addresses: &[String],
		destinations: &[String],
	) -> bool {
		let mut domains: Vec<String> = own_addresses
			.iter()
			.filter_map(|address| Some(address.rsplit_once('@')?.1.to_ascii_lowercase()))
			.collect();
		domains.sort();
		domains.dedup();
		if domains.is_empty() {
			domains.push(String::new());
		}
		domains
			.into_iter()
			.map(|domain| Target {
				domain,
				account: Some(account.to_string()),
			})
			.any(|from| {
				destinations
					.iter()
					.any(|destination| self.refuses_recipient(destination, &from))
			})
	}
}

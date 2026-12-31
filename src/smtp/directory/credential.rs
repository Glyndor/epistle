//! Which credential a session authenticated with.

use std::net::IpAddr;

use super::Directory;
use crate::config::Protocol;

impl Directory {
	/// The stored PHC hash of `account`'s app password labelled `label`,
	/// which names the credential (see [`crate::evidence::bindings`]).
	pub fn app_password_hash(&self, account: &str, label: &str) -> Option<String> {
		self.app_passwords
			.get(&account.to_ascii_lowercase())?
			.iter()
			.find(|entry| entry.label == label)
			.map(|entry| entry.hash.clone())
	}

	/// Hand the successful sign-in of `account`'s app password `label` to the
	/// history writer. Never waits and never fails.
	pub(super) fn note_app_password_use(
		&self,
		account: &str,
		label: &str,
		ip: Option<IpAddr>,
		protocol: Protocol,
	) {
		let Some(recorder) = &self.app_use else {
			return;
		};
		let account = account.to_ascii_lowercase();
		let app = self
			.app_passwords
			.get(&account)
			.and_then(|list| list.iter().find(|entry| entry.label == label));
		if let Some(app) = app {
			recorder.note(&account, app, ip, protocol);
		}
	}
}

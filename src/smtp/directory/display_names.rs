//! The name each account shows in the `From` header of mail the server
//! writes for it.

use super::Directory;

impl Directory {
	/// Attach the display name of each account that has one, as
	/// `(account, name)`.
	pub fn with_display_names(mut self, names: impl IntoIterator<Item = (String, String)>) -> Self {
		self.display_names = names
			.into_iter()
			.map(|(account, shown)| (account.to_ascii_lowercase(), shown))
			.collect();
		self
	}

	/// The display name of `account`, when it has one.
	pub fn display_name(&self, account: &str) -> Option<&str> {
		self.display_names
			.get(&account.to_ascii_lowercase())
			.map(String::as_str)
	}
}

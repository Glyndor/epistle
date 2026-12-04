//! Account-name arguments on the command line.
//!
//! An account identifier is stored in lowercase (it doubles as the mailbox
//! directory name), so every argument that names an account is read in that
//! form: `account show Alice` finds `alice`. Whether the name is acceptable
//! is still decided by the store.

use crate::directory_store::account_name;

/// Clap value parser for an argument naming an existing account.
pub(crate) fn parse(raw: &str) -> Result<String, String> {
	Ok(account_name(raw))
}

/// Clap value parser for the name `account purge-trace` deletes the data of:
/// exactly as written, because the directories it names come from SQL and LDAP
/// origins that keep their case and their dots. Only a name that cannot be one
/// directory (`.`, `..`, a separator, an absolute path, a control character) is
/// refused.
pub(crate) fn parse_exact(raw: &str) -> Result<String, String> {
	crate::util::path_component::AccountName::new(raw)
		.map(|name| name.as_str().to_string())
		.map_err(|_| "not a name that can be an account directory".to_string())
}

/// The stored form of a name typed for a new account, with a note on stderr
/// when it differs from what was typed, so the operator knows to use the
/// stored form from now on. The note repeats neither name: an account name
/// is personal data, and stderr often ends up in a log.
pub(crate) fn for_new_account(typed: &str) -> String {
	let stored = account_name(typed);
	if stored != typed {
		eprintln!(
			"note: the account name is stored in lowercase without surrounding spaces; \
			 use that form from now on"
		);
	}
	stored
}

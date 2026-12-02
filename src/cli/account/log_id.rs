//! `epistle account find-log-id`, and the pseudonym `account show` prints.
//!
//! A log pseudonym has two formats (see [`crate::log_id`]): `acct-` plus 32
//! hex characters for an account that holds an identifier, `acct-` plus 12
//! for the one derived from a name. The first is looked up in the
//! identifier registry, which also remembers removed accounts; the second by
//! name, as older releases wrote it.

use std::io::Write;
use std::process::ExitCode;

use serde_json::json;

use crate::cli::json_out::Report;
use crate::cli::style;
use crate::directory_store::{AccountId, AccountStore};

/// Hex characters of a pseudonym that comes from an identifier.
const ID_HEX: usize = 32;

/// The pseudonym `account show` prints: the one of the account's identifier,
/// or the legacy one for an account that has none yet.
pub(crate) fn shown(name: &str, id: Option<AccountId>) -> String {
	match id {
		Some(id) => crate::log_id::of(&id),
		None => crate::log_id::legacy(name),
	}
}

/// Whether `text` is a pseudonym of the identifier format.
fn is_id_format(text: &str) -> bool {
	text.strip_prefix("acct-").is_some_and(|rest| {
		rest.len() == ID_HEX && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
	})
}

/// Print the name of every account whose log pseudonym is `id`.
///
/// A pseudonym of the identifier format is searched in the registry; the
/// account it names may have been removed, which is printed as
/// `<name> (removed)` and listed under `removed` in JSON (`accounts` holds
/// only the accounts that still exist). A pseudonym of the name format is
/// matched against every account name; a login that was an address (SMTP and
/// IMAP clients often present one) is pseudonymised as a whole, so an account
/// also matches when one of its addresses does. A miss prints nothing and
/// fails.
pub(crate) fn find_log_id_with_store(
	store: &AccountStore,
	id: &str,
	out: &mut dyn Write,
	json: bool,
) -> ExitCode {
	let id = id.trim().to_ascii_lowercase();
	if is_id_format(&id) {
		find_by_id(store, &id, out, json)
	} else {
		find_by_name(store, &id, out, json)
	}
}

fn find_by_id(store: &AccountStore, id: &str, out: &mut dyn Write, json: bool) -> ExitCode {
	let matches = match store.accounts_with_id(|held| crate::log_id::of(held) == id) {
		Ok(matches) => matches,
		Err(error) => {
			style::error(format_args!("reading the account identifiers: {error}"));
			return ExitCode::FAILURE;
		}
	};
	if matches.is_empty() {
		return crate::cli::exit::refused("no account matches that log id on this server");
	}
	let (live, gone): (Vec<_>, Vec<_>) = matches.iter().partition(|found| found.exists);
	let mut report = Report::new(out, json);
	for found in &live {
		report.line(&found.name);
	}
	for found in &gone {
		report.line(format_args!("{} (removed)", found.name));
	}
	let live: Vec<&String> = live.iter().map(|found| &found.name).collect();
	let mut view = json!({ "log_id": id, "accounts": live });
	if !gone.is_empty() {
		let gone: Vec<&String> = gone.iter().map(|found| &found.name).collect();
		view["removed"] = json!(gone);
	}
	report.object(view)
}

fn find_by_name(store: &AccountStore, id: &str, out: &mut dyn Write, json: bool) -> ExitCode {
	let mut views = store.account_views();
	views.sort_by(|a, b| a.0.cmp(&b.0));
	let found: Vec<&String> = views
		.iter()
		.filter(|(name, addresses, _)| {
			crate::log_id::legacy(name) == id
				|| addresses
					.iter()
					.any(|address| crate::log_id::legacy(address) == id)
		})
		.map(|(name, _, _)| name)
		.collect();
	if found.is_empty() {
		return crate::cli::exit::refused("no account matches that log id on this server");
	}
	let mut report = Report::new(out, json);
	for name in &found {
		report.line(name);
	}
	report.object(json!({ "log_id": id, "accounts": found }))
}

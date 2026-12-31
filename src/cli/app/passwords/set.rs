//! `epistle app-password set`: change the protocols an app password opens.

use std::process::ExitCode;

use super::open_known;
use crate::config::{Config, Protocol};
use crate::directory_store::AccountStore;
use crate::directory_store::app_passwords::protocols;

/// Limit `account`'s app password `label` to the protocols of `list`, or lift
/// the limit with `all`.
pub(super) fn set(
	config: &Config,
	(account, label): (&str, &str),
	list: &str,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let wanted = match protocols::parse_list(list) {
		Ok(wanted) => wanted,
		Err(error) => {
			return crate::cli::exit::refused(format_args!(
				"account {account}: app-password protocols: {error}"
			));
		}
	};
	let mut store = match open_known(config, account, label) {
		Ok(store) => store,
		Err(code) => return code,
	};
	if let Some(wanted) = &wanted {
		warn_unusable(config, account, wanted);
	}
	let seen = match super::read::entry(&store, account, label) {
		Ok(entry) => entry,
		Err(code) => return code,
	};
	let unchanged = seen.protocols == wanted;
	let fields = serde_json::json!({
		"account": account, "label": label, "protocols": wanted,
	});
	if !unchanged && let Err(error) = store.set_protocols_read(account, &seen, wanted) {
		let code = crate::cli::exit::for_store_error(&error);
		crate::cli::style::error(error);
		return code;
	}
	let waited = crate::cli::account::reload::wait(
		&config.data_dir.join("app_passwords.toml"),
		&mut crate::cli::style::stderr(),
	);
	let mut report = crate::cli::json_out::Report::new(out, json);
	report.line(format_args!(
		"set the protocols of app password \"{label}\" for {account}"
	));
	report.change("set", !unchanged, fields, Some(waited.into()))
}

/// Say on standard error which protocols of `list` the app password cannot
/// open as things stand. Says nothing when the accounts cannot be read.
pub(super) fn warn_unusable(config: &Config, account: &str, list: &[Protocol]) {
	let Ok(store) = AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	) else {
		return;
	};
	let directory = store.handle().current();
	for warning in protocols::warnings(account, list, |protocol| {
		directory.is_protocol_allowed(account, protocol)
	}) {
		crate::cli::style::warn(warning);
	}
}

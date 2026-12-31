//! Revoking one app password.

use std::process::ExitCode;

use super::read;
use crate::config::Config;
use crate::directory_store::AppPasswordStore;

/// Revoke an account's app password by label. Asks
/// `Revoke app password "<label>" for "<account>"? [y/N]` on a
/// terminal; `yes` (`--yes` / `-y`) skips it. Without `--yes` on a
/// non-interactive stdin the command refuses with exit code 2 and a
/// message that names `--yes`.
pub(in crate::cli) fn revoke(
	config: &Config,
	account: &str,
	label: &str,
	yes: bool,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let open = || {
		AppPasswordStore::open(&config.data_dir).map_err(|error| {
			crate::cli::style::error(format_args!("opening app-password store: {error}"));
			ExitCode::FAILURE
		})
	};
	let asked = match open().and_then(|store| read::entry(&store, account, label)) {
		Ok(entry) => entry,
		Err(code) => return code,
	};
	let question = format!("Revoke app password \"{label}\" for \"{account}\"? [y/N]");
	if let Err(code) =
		crate::cli::prompt::confirm_destructive("app-password-revoke", &question, yes)
	{
		return code;
	}
	// Read again: a sign-in may have rewritten the hash while the question
	// was open.
	let mut store = match open() {
		Ok(store) => store,
		Err(code) => return code,
	};
	let seen = match read::still(&store, account, &asked) {
		Ok(entry) => entry,
		Err(code) => return code,
	};
	let _ = crate::cli::trail::open(config);
	let id = crate::cli::trail::identifier(config, account);
	match store.remove_read(account, &seen) {
		Ok(()) => {
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::AppPasswordRevoked,
				account,
				id,
			);
			let mut report = crate::cli::json_out::Report::new(out, json);
			report.line(format_args!(
				"revoked app password \"{label}\" for {account}"
			));
			let fields = serde_json::json!({ "account": account, "label": label });
			report.change("revoke", true, fields, None)
		}
		Err(error) => {
			let code = crate::cli::exit::for_store_error(&error);
			crate::cli::style::error(error);
			code
		}
	}
}

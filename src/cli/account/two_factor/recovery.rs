//! `epistle account 2fa recovery regenerate <account>`.

use std::cell::Cell;
use std::io::Write;
use std::process::ExitCode;

use crate::cli::{prompt, style};
use crate::directory_store::{AccountStore, DynamicAccount, NewCodes, issue_recovery_codes};

/// Replace the recovery codes of `name` and print the new ones. The old ones
/// stop working, so it asks first.
pub(crate) fn two_factor_recovery_regenerate(
	store: &AccountStore,
	name: &str,
	yes: bool,
	out: &mut dyn Write,
	json: bool,
) -> ExitCode {
	let Some(account) = store.dynamic_account(name) else {
		return crate::cli::exit::refused(format_args!("no such account: {name}"));
	};
	if account.totp_secret.is_none() {
		return crate::cli::exit::refused(format_args!("account {name} has no second factor"));
	}
	let question =
		format!("Replace the recovery codes of {name}? The ones it has stop working. [y/N]");
	if let Err(code) =
		prompt::confirm_destructive("account 2fa recovery regenerate", &question, yes)
	{
		return code;
	}
	commit_recovery_regenerate(store, name, &account, out, json)
}

/// Write new recovery codes for `name`, but only if it is still the account
/// `started` describes. The account the command started with is compared by
/// its id and its credential mark; a different one that took the name while
/// the command waited is left as it is.
pub(crate) fn commit_recovery_regenerate(
	store: &AccountStore,
	name: &str,
	started: &DynamicAccount,
	out: &mut dyn Write,
	json: bool,
) -> ExitCode {
	let (started_id, started_marker) = (started.id, started.credential_marker());
	let issued = match issue_recovery_codes() {
		Ok(issued) => issued,
		Err(error) => {
			style::error(format_args!("account {name}: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let changed = Cell::new(false);
	let same_account = |current: &DynamicAccount| {
		let same = current.id == started_id && current.credential_marker() == started_marker;
		changed.set(!same);
		same
	};
	match store.replace_recovery_codes_if(name, issued, same_account) {
		Ok(NewCodes { codes, unsynced }) => {
			if let Some(error) = unsynced {
				style::error(format_args!("account {name}: warning: {error}"));
			}
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::TotpRecoveryReplaced,
				name,
				started_id,
			);

			let mut report = crate::cli::json_out::Report::new(out, json);
			report.line("new recovery codes, shown only now:");
			for code in &codes {
				report.line(code);
			}
			let fields = serde_json::json!({ "account": name, "recovery_codes": codes });
			report.change("2fa recovery regenerate", true, fields, None)
		}
		Err(_) if changed.get() => crate::cli::exit::refused(format_args!(
			"account {name} changed meanwhile; nothing was changed; start again"
		)),
		Err(error) => {
			let code = crate::cli::exit::for_store_error(&error);
			style::error(format_args!("account {name}: {error}"));
			code
		}
	}
}

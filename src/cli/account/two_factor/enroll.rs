//! `epistle account 2fa enroll <account>`.

use std::cell::Cell;
use std::io::Write;
use std::process::ExitCode;

use crate::cli::style;
use crate::directory_store::{AccountStore, DynamicAccount, NewCodes, issue_recovery_codes};

/// Show `secret` as an `otpauth://` URI, ask `read_code` for its first code and
/// only then put it in force for `name`. The URI goes to stderr with `--json`,
/// so stdout holds the result alone. The account is the one `name` names when
/// the command starts: a different account that takes the name meanwhile is
/// left as it is.
pub(crate) fn two_factor_enroll(
	store: &AccountStore,
	name: &str,
	issuer: &str,
	secret: &str,
	read_code: impl FnOnce() -> Option<String>,
	out: &mut dyn Write,
	json: bool,
) -> ExitCode {
	let Some(account) = store.dynamic_account(name) else {
		return crate::cli::exit::refused(format_args!("no such account: {name}"));
	};
	let (started_id, started_marker) = (account.id, account.credential_marker());
	let uri = crate::totp::provisioning_uri(issuer, name, secret);
	if json {
		let _ = writeln!(style::stderr(), "{uri}");
	} else {
		let _ = writeln!(out, "{uri}");
		let _ = out.flush();
	}
	let Some(code) = read_code() else {
		return crate::cli::exit::refused("no code was given; nothing was changed");
	};
	let now = crate::limits::epoch_now();
	let Some(step) = crate::totp::accepted_step(secret, code.trim(), now) else {
		return crate::cli::exit::refused("the code is not right; nothing was changed");
	};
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
	match store.activate_totp_if(name, secret.to_string(), step, issued, same_account) {
		Ok(NewCodes { codes, unsynced }) => {
			if let Some(error) = unsynced {
				style::error(format_args!("account {name}: warning: {error}"));
			}
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::TotpEnrolled,
				name,
				started_id,
			);

			let mut report = crate::cli::json_out::Report::new(out, json);
			report.line("2fa enabled; recovery codes, shown only now:");
			for code in &codes {
				report.line(code);
			}
			let fields = serde_json::json!({
				"account": name,
				"enrolled": true,
				"recovery_codes": codes,
			});
			report.change("2fa enroll", true, fields, None)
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

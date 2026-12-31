//! Handlers for `epistle account 2fa show|disable <account>`; `enroll` and
//! `recovery regenerate` are in the submodules.
//!
//! Lives in a sibling so the umbrella `src/cli/account/mod.rs` stays under the
//! per-file code-line budget. The store already exposes
//! `AccountStore::set_totp` (cleared via `None`): `disable` is a thin
//! wrapper around that with the same destructive confirmation the
//! other `-remove` actions carry. `show` reports the boolean enrolment
//! and never the secret itself: printing the secret would let anyone
//! with shell history forge codes.

use std::process::ExitCode;

use crate::directory_store::StoreError;

use crate::cli::prompt;
use crate::cli::style;

mod enroll;
mod recovery;

pub(crate) use enroll::two_factor_enroll;
pub(crate) use recovery::{commit_recovery_regenerate, two_factor_recovery_regenerate};

/// Print whether `name` has a TOTP secret enrolled. Reads the in-memory
/// mirror of the dynamic store; the file watcher keeps that mirror
/// current without needing a restart, and the secret itself is never
/// inspected (the `Option` shape is enough to answer the question).
pub(crate) fn two_factor_show(
	store: &crate::directory_store::AccountStore,
	name: &str,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let Some(account) = store.dynamic_account(name) else {
		return crate::cli::exit::refused(format_args!("no such account: {name}"));
	};
	let enrolled = account.totp_secret.is_some();
	let _ = writeln!(out, "name: {name}");
	let _ = writeln!(out, "enrolled: {}", if enrolled { "yes" } else { "no" });
	ExitCode::SUCCESS
}

/// Drop the TOTP secret on `name`. Carries the destructive-action gate
/// the rest of the umbrella uses (`confirm_destructive`) so an
/// interactive terminal asks, a non-interactive run without `--yes`
/// refuses with exit code 2.
pub(crate) fn two_factor_disable(
	store: &crate::directory_store::AccountStore,
	name: &str,
	yes: bool,
	out: &mut dyn std::io::Write,
	json: bool,
) -> ExitCode {
	two_factor_disable_with(store, name, out, json, |question| {
		prompt::confirm_destructive("account 2fa disable", question, yes)
	})
}

/// [`two_factor_disable`] with the answer supplied by `confirm`. The account
/// is identified before the question is asked and the secret is cleared only
/// on that same account: a name re-created while the answer is pending is
/// left alone.
pub(crate) fn two_factor_disable_with(
	store: &crate::directory_store::AccountStore,
	name: &str,
	out: &mut dyn std::io::Write,
	json: bool,
	confirm: impl FnOnce(&str) -> Result<(), ExitCode>,
) -> ExitCode {
	let Some(holder) = store.holder_of(name) else {
		return crate::cli::exit::refused(format_args!("no such account: {name}"));
	};
	let question = format!(
		"Remove TOTP secret for {name}? After this, the password is the only factor. [y/N]"
	);
	if let Err(code) = confirm(&question) {
		return code;
	}
	let id = store.account_id(name);
	// Asked before the secret goes.
	let records_stay = store.factor_secret_unreadable(name);
	match store.set_totp_if(name, None, |current| holder.is(current)) {
		Ok(()) => {
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::TotpDisabled,
				name,
				id,
			);

			let mut report = crate::cli::json_out::Report::new(out, json);
			report.line("2fa disabled");
			let mut fields = serde_json::json!({ "account": name, "enrolled": false });
			if records_stay {
				report.line(
					"warning: the stored secret cannot be opened, so any recovery codes \
					 of it stay in second_factor.toml",
				);
				fields["records_removed"] = serde_json::Value::Bool(false);
			}
			report.change("2fa disable", true, fields, None)
		}
		Err(error) => {
			let code = crate::cli::exit::for_store_error(&error);
			match error {
				StoreError::NotFound(_) if store.is_static(name) => {
					style::error(format_args!("no such account: {name}"))
				}
				StoreError::NotFound(_) => style::error(format_args!(
					"no such account, or it changed while the disable was confirmed: {name}; nothing was changed"
				)),
				other => style::error(format_args!("account {name}: {other}")),
			}
			code
		}
	}
}

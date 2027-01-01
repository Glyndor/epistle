//! `account sign-out`: end the sessions and tokens of one account.

use std::io::Write;
use std::process::ExitCode;

use serde_json::json;

use crate::cli::json_out::Report;
use crate::directory_store::{AccountStore, StoreError};

use super::{handle_error, wait_after_write};

/// `account sign-out`: the store bumps the credential generation, so every
/// session opened before is no longer current. Only accounts kept by the
/// server have one; a configuration, SQL or LDAP name is `NotFound` here.
pub(crate) fn sign_out_with_store(
	store: &AccountStore,
	name: &str,
	out: &mut dyn Write,
	json: bool,
) -> ExitCode {
	let mut report = Report::new(out, json);
	let id = store.account_id(name);
	match store.sign_out(name) {
		Ok(_) => {
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::SignedOut,
				name,
				id,
			);
			report.line(format_args!(
				"sessions of {name} end at their next check; the password, the second factor and the app passwords stay"
			));
			let reload = wait_after_write(store);
			report.change("sign-out", true, json!({ "account": name }), Some(reload))
		}
		Err(StoreError::NotFound(_)) => {
			super::super::style::error(format_args!(
				"account {name}: only accounts kept by the server can be signed out this way"
			));
			crate::cli::exit::for_store_error(&StoreError::NotFound(name.to_owned()))
		}
		Err(error) => handle_error(name, error),
	}
}

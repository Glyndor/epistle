//! `epistle app-password list`: every app password with its settings and its
//! last use, never the secret or its hash.

use std::process::ExitCode;

use crate::config::Config;
use crate::directory_store::app_passwords::last_use::{Details, Uses};
use crate::directory_store::app_passwords::protocols;
use crate::directory_store::{AccountStore, AppPasswordStore};

/// List the app passwords of every account, or of `account` alone when it is
/// given, one per line or, with `json`, as an array of objects.
pub(in crate::cli) fn list(
	config: &Config,
	account: Option<&str>,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let store = match AppPasswordStore::open(&config.data_dir) {
		Ok(store) => store,
		Err(error) => {
			crate::cli::style::error(format_args!("opening app-password store: {error}"));
			return ExitCode::FAILURE;
		}
	};
	// An app password written for an earlier holder of the name is not listed
	// under the account that holds the name now.
	let accounts = match AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	) {
		Ok(accounts) => accounts,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot open the account store: {error}"));
			return ExitCode::FAILURE;
		}
	};
	// The history is extra: the credentials are listed without it.
	let uses = Uses::load(&config.data_dir).unwrap_or_else(|error| {
		crate::cli::style::warn(format_args!("cannot read the last use: {error}"));
		Uses::default()
	});
	let rows = store
		.list_held(|name| accounts.account_id(name))
		.into_iter()
		.filter(|(owner, ..)| account.is_none_or(|wanted| owner.eq_ignore_ascii_case(wanted)))
		.map(|row| {
			let details = store
				.for_account(&row.0)
				.iter()
				.find(|app| app.label == row.1)
				.map(|app| Details::of(&row.0, app, &uses))
				.unwrap_or_default();
			(row, details)
		});
	if json {
		let rows = rows
			.map(
				|((account, label, expires_at, ip_cidr, save_sent), details)| {
					serde_json::json!({
						"account": account,
						"label": label,
						"expires_at": expires_at,
						"ip_cidr": ip_cidr,
						"save_sent": save_sent,
						"protocols": details.protocols,
						"created_at": details.created_at,
						"last_used": details.last_used,
					})
				},
			)
			.collect();
		return crate::cli::json_out::print(out, &serde_json::Value::Array(rows));
	}
	for ((account, label, expires_at, ip_cidr, save_sent), details) in rows {
		let expiry = expires_at.map_or_else(|| "never".to_string(), crate::clock::rfc3339_or_epoch);
		let cidr = ip_cidr.unwrap_or_else(|| "any".to_string());
		let save_sent = match save_sent {
			Some(true) => "save_sent=on",
			Some(false) => "save_sent=off",
			None => "save_sent=default",
		};
		let opens = details.protocols.map_or_else(
			|| "all".to_string(),
			|list| {
				let names: Vec<&str> = list.into_iter().map(protocols::name).collect();
				names.join(",")
			},
		);
		let created = details
			.created_at
			.map_or_else(|| "unknown".to_string(), crate::clock::rfc3339_or_epoch);
		let last_used = details.last_used.map_or_else(
			|| "never".to_string(),
			|used| {
				format!(
					"{} from {} via {}",
					crate::clock::rfc3339_or_epoch(used.at),
					used.ip
						.map_or_else(|| "unknown".to_string(), |ip| ip.to_string()),
					protocols::name(used.protocol)
				)
			},
		);
		let (account, label) = (
			crate::cli::term::sanitize(&account),
			crate::cli::term::sanitize(&label),
		);
		if writeln!(
			out,
			"{account}\t{label}\texpires={expiry}\tip={cidr}\t{save_sent}\tprotocols={opens}\tcreated={created}\tlast_used={last_used}"
		)
		.is_err()
		{
			return ExitCode::FAILURE;
		}
	}
	ExitCode::SUCCESS
}

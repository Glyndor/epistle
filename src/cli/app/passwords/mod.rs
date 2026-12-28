//! `epistle app-password`: create, list and revoke per-account app passwords
//! (secondary mail credentials for IMAP/SMTP).

use std::process::ExitCode;

use clap::Subcommand;

use crate::config::Config;
use crate::directory_store::{AccountStore, AppPassword, AppPasswordStore};

/// The `epistle app-password …` resource actions.
#[derive(Debug, Subcommand)]
pub enum AppPasswordCli {
	/// List every account's app passwords (never the secret).
	List {
		/// Restrict the list to one account.
		#[arg(long, value_name = "ACCOUNT", value_parser = crate::cli::account::name::parse)]
		account: Option<String>,
		/// Print a JSON array of `{"account", "label", "expires_at",
		/// "ip_cidr"}` objects.
		#[arg(long)]
		json: bool,
	},
	/// Create an app password and print it once.
	///
	/// Create a new app password for an account. The plaintext secret is
	/// printed once and never stored.
	Create {
		/// The account the app password belongs to.
		#[arg(value_name = "ACCOUNT", value_parser = crate::cli::account::name::parse)]
		account: String,
		/// A human-readable label for this credential (e.g. `iphone`).
		#[arg(value_name = "LABEL")]
		label: String,
		/// Optional expiry as Unix epoch seconds.
		#[arg(long, value_name = "EPOCH")]
		expires_at: Option<u64>,
		/// Optional single-CIDR client-IP allowlist (e.g. `203.0.113.0/24`).
		#[arg(long, value_name = "CIDR")]
		ip_cidr: Option<String>,
		/// Optional override for this credential's `save_sent`
		/// setting. With no override the credential inherits the
		/// account-wide value; `on` opts this credential in (a
		/// mailbox-only phone that should pollute its own Sent),
		/// `off` opts it out (a relay, a read-only phone).
		#[arg(long, value_name = "STATE")]
		save_sent: Option<String>,
		/// The class granted to mail sent with this credential
		/// (`transactional`, `marketing`, `personal`).
		#[arg(long, value_name = "CLASS", value_parser = crate::evidence::class::parse_arg)]
		class: Option<crate::evidence::MailClass>,
	},
	/// Replace an app password's secret and print the new one once.
	///
	/// The label, expiry, address range and `save-sent` setting stay. The old
	/// secret stops working at once, so every client that uses it has to be
	/// given the new one.
	Rotate {
		/// The account the app password belongs to.
		#[arg(value_name = "ACCOUNT", value_parser = crate::cli::account::name::parse)]
		account: String,
		/// The label of the app password to rotate.
		#[arg(value_name = "LABEL")]
		label: String,
		/// Skip the interactive confirmation. A non-interactive run
		/// without `--yes` is refused with exit code 2.
		#[arg(long, short = 'y')]
		yes: bool,
		/// Check that the app password exists and change nothing.
		#[arg(long)]
		dry_run: bool,
	},
	/// Give an app password a new label.
	///
	/// The secret and every setting stay, so clients keep working; only the
	/// name it is listed and revoked under changes.
	Rename {
		/// The account the app password belongs to.
		#[arg(value_name = "ACCOUNT", value_parser = crate::cli::account::name::parse)]
		account: String,
		/// The current label.
		#[arg(value_name = "LABEL")]
		label: String,
		/// The new label (1 to 64 characters, no control characters).
		#[arg(value_name = "NEW_LABEL")]
		new_label: String,
		/// Check the rename and change nothing.
		#[arg(long)]
		dry_run: bool,
	},
	/// Revoke an existing app password by label.
	Revoke {
		/// The account the app password belongs to.
		#[arg(value_name = "ACCOUNT", value_parser = crate::cli::account::name::parse)]
		account: String,
		/// The label of the app password to revoke.
		#[arg(value_name = "LABEL")]
		label: String,
		/// Skip the interactive confirmation. A non-interactive run
		/// without `--yes` is refused with exit code 2.
		#[arg(long, short = 'y')]
		yes: bool,
	},
}

/// Generate a strong random secret, hash it (argon2id) and store it for
/// `account` under `label`. The plaintext secret is printed once and never
/// stored. `expires_at` is epoch seconds; `ip_cidr` a single CIDR allowlist.
///
/// Refuses unknown or static accounts: an app password created under a
/// name nobody owns is orphan data the next account with the same name
/// inherits, and static accounts are not addressable through the
/// mutable `AppPasswordStore`. The check opens the account store
/// (the same kind of check `epistle masked` performs) so the failure
/// surfaces before any persistence happens.
#[allow(clippy::too_many_arguments)]
pub(in crate::cli) fn create(
	config: &Config,
	account: &str,
	label: &str,
	expires_at: Option<u64>,
	ip_cidr: Option<String>,
	save_sent: Option<String>,
	class: Option<crate::evidence::MailClass>,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	if let Some(problem) = crate::util::label_rule::problem(label) {
		return crate::cli::exit::refused(problem);
	}
	// Every argument is checked before the account store is opened or
	// anything is bound, so a bad value exits with 2 whatever the data
	// directory holds.
	let save_sent = match save_sent {
		Some(raw) => match crate::cli::account::parse_on_off(&raw) {
			Ok(value) => Some(value),
			Err(error) => {
				return crate::cli::exit::refused(format_args!(
					"account {account}: app-password save-sent: {error}"
				));
			}
		},
		None => None,
	};
	if let Some(spec) = &ip_cidr
		&& crate::cidr::Cidr::parse(spec).is_none()
	{
		return crate::cli::exit::refused(crate::cidr::Cidr::refusal(spec));
	}
	let account_id = match ensure_known_dynamic_account(config, account) {
		Ok(account_id) => account_id,
		Err(code) => return code,
	};
	let secret = match crate::cli::generate_secret() {
		Some(secret) => secret,
		None => {
			crate::cli::style::error("cannot gather randomness for the secret");
			return ExitCode::FAILURE;
		}
	};
	// App-password secrets are URL-safe base64 generated by the CSPRNG;
	// the password policy's prepare step is a no-op here even when unicode
	// passwords are enabled, so we hash the secret as-is.
	let hash = match crate::smtp::auth::hash_password(&secret) {
		Ok(hash) => hash,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot hash secret: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let mut store = match AppPasswordStore::open(&config.data_dir) {
		Ok(store) => store,
		Err(error) => {
			crate::cli::style::error(format_args!("opening app-password store: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let fields = serde_json::json!({
		"account": account, "label": label, "secret": secret,
		"expires_at": expires_at, "ip_cidr": ip_cidr, "save_sent": save_sent,
	});
	// Bound before the credential exists: a binding to a hash nobody holds
	// is inert, a credential without its binding would send as personal.
	if let Some(class) = class {
		let key = crate::evidence::bindings::app_password_key(&hash);
		if let Err(error) = crate::evidence::bindings::update(&config.data_dir, |bindings| {
			bindings.credentials.insert(key, class);
		}) {
			crate::cli::style::error(format_args!("binding the class: {error}"));
			return ExitCode::FAILURE;
		}
	}
	let app = AppPassword {
		number: 0,
		label: label.to_string(),
		hash,
		expires_at,
		ip_cidr,
		save_sent,
		account_id,
	};
	let gate = match AccountStore::gate_from_config(config, account) {
		Ok(gate) => gate,
		Err(error) => {
			crate::cli::style::error(format_args!("account {account}: {error}"));
			return ExitCode::FAILURE;
		}
	};
	match store.add_within(account, app, Some(&gate)) {
		Ok(()) => {
			let mut report = crate::cli::json_out::Report::new(out, json);
			report.line(format_args!(
				"created app password \"{label}\" for {account}"
			));
			report.line(format_args!("secret (shown once): {secret}"));
			report.change("create", true, fields, None)
		}
		Err(error) => {
			let code = crate::cli::exit::for_store_error(&error);
			crate::cli::style::error(error);
			code
		}
	}
}

/// Open the account store and refuse anything that is not a real
/// dynamic account (exit code 2; a store that cannot be opened is 1). `AppPasswordStore::add` does not enforce this, so
/// a typo (or a hostile `epistle app-password-create` against a fresh
/// `data_dir`) would otherwise produce an orphan credential that a
/// later account with the same name inherits. Static accounts are
/// not dynamic, so we reject them too: `AppPasswordStore` would not
/// be able to attribute the credential to them anyway. Answers the identifier
/// the account holds, if it has one yet, for the credential to record.
fn ensure_known_dynamic_account(
	config: &Config,
	account: &str,
) -> Result<Option<crate::directory_store::AccountId>, ExitCode> {
	let store = AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.map_err(|error| {
		crate::cli::style::error(format_args!("opening account store: {error}"));
		ExitCode::FAILURE
	})?;
	if store.is_static(account) {
		return Err(crate::cli::exit::policy(format_args!(
			"account {account} is a static account; edit mail.toml to manage its credentials"
		)));
	}
	let Some(_) = first_address(&store, account) else {
		return Err(crate::cli::exit::refused(format_args!(
			"no such account: {account}"
		)));
	};
	Ok(store.account_id(account))
}

/// The first address of `account` from the account store's view, or
/// `None` when no such account exists in either static or dynamic
/// tables. A static account was filtered out one line above, so a
/// `Some` here proves the account is dynamic.
fn first_address(store: &AccountStore, account: &str) -> Option<String> {
	store
		.account_views()
		.into_iter()
		.find(|(name, _, _)| name == account)
		.map(|(_, addresses, _)| addresses.into_iter().next().unwrap_or_default())
}

/// List the app passwords (never the secret or hash) of every account, or
/// of `account` alone when it is given, one per line or, with `json`, as
/// an array of objects.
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
	let rows = store
		.list_held(|name| accounts.account_id(name))
		.into_iter()
		.filter(|(owner, ..)| account.is_none_or(|wanted| owner.eq_ignore_ascii_case(wanted)));
	if json {
		let rows = rows
			.map(|(account, label, expires_at, ip_cidr, save_sent)| {
				serde_json::json!({
					"account": account,
					"label": label,
					"expires_at": expires_at,
					"ip_cidr": ip_cidr,
					"save_sent": save_sent,
				})
			})
			.collect();
		return crate::cli::json_out::print(out, &serde_json::Value::Array(rows));
	}
	for (account, label, expires_at, ip_cidr, save_sent) in rows {
		let expiry = expires_at.map_or_else(|| "never".to_string(), crate::clock::rfc3339_or_epoch);
		let cidr = ip_cidr.unwrap_or_else(|| "any".to_string());
		let save_sent = match save_sent {
			Some(true) => "save_sent=on",
			Some(false) => "save_sent=off",
			None => "save_sent=default",
		};
		let (account, label) = (
			crate::cli::term::sanitize(&account),
			crate::cli::term::sanitize(&label),
		);
		if writeln!(
			out,
			"{account}\t{label}\texpires={expiry}\tip={cidr}\t{save_sent}"
		)
		.is_err()
		{
			return ExitCode::FAILURE;
		}
	}
	ExitCode::SUCCESS
}

/// Run `epistle app-password …` against the same handlers the flat
/// forms use. The actions live as a resource so a single root
/// (`epistle app-password …`) covers list, create, and revoke.
pub(in crate::cli) fn run(
	config: &Config,
	action: AppPasswordCli,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	match action {
		AppPasswordCli::List {
			account,
			json: leaf,
		} => list(config, account.as_deref(), leaf || json, out),
		AppPasswordCli::Create {
			account,
			label,
			expires_at,
			ip_cidr,
			save_sent,
			class,
		} => create(
			config, &account, &label, expires_at, ip_cidr, save_sent, class, json, out,
		),
		AppPasswordCli::Rotate {
			account,
			label,
			yes,
			dry_run,
		} => rotate(config, (&account, &label), (yes, dry_run), json, out),
		AppPasswordCli::Rename {
			account,
			label,
			new_label,
			dry_run,
		} => rename(config, (&account, &label), &new_label, dry_run, json, out),
		AppPasswordCli::Revoke {
			account,
			label,
			yes,
		} => revoke(config, &account, &label, yes, json, out),
	}
}

/// Open the store and check that `account` has an app password `label`
/// (exit code 2 when it has not).
fn open_known(config: &Config, account: &str, label: &str) -> Result<AppPasswordStore, ExitCode> {
	let store = AppPasswordStore::open(&config.data_dir).map_err(|error| {
		crate::cli::style::error(format_args!("opening app-password store: {error}"));
		ExitCode::FAILURE
	})?;
	let known = store
		.list()
		.iter()
		.any(|(owner, name, _, _, _)| owner.eq_ignore_ascii_case(account) && name == label);
	if known {
		return Ok(store);
	}
	Err(crate::cli::exit::refused(format!(
		"{} has no app password \"{}\"",
		account.to_ascii_lowercase(),
		crate::cli::term::sanitize(label)
	)))
}

/// Replace the secret of `account`'s app password `label`: a new random
/// secret, hashed with argon2id, written over the old hash in one locked
/// edit. The new secret is printed once and never stored. Asks first,
/// because every client using the old secret stops working; `--dry-run`
/// checks that the app password exists and prints no secret.
fn rotate(
	config: &Config,
	(account, label): (&str, &str),
	(yes, dry_run): (bool, bool),
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	if let Err(code) = open_known(config, account, label) {
		return code;
	}
	let mut report = crate::cli::json_out::Report::new(out, json);
	let fields = serde_json::json!({ "account": account, "label": label });
	if dry_run {
		report.line(format_args!(
			"would replace the secret of app password \"{label}\" for {account}"
		));
		let mut object = crate::cli::json_out::change_object("rotate", false, fields, None);
		object["result"] = "dry-run".into();
		return report.object(object);
	}
	let question = format!(
		"Replace the secret of app password \"{label}\" for \"{account}\"? \
		 The old secret stops working at once. [y/N]"
	);
	if let Err(code) =
		crate::cli::prompt::confirm_destructive("app-password rotate", &question, yes)
	{
		return code;
	}
	let Some(secret) = crate::cli::generate_secret() else {
		crate::cli::style::error("cannot gather randomness for the secret");
		return ExitCode::FAILURE;
	};
	let hash = match crate::smtp::auth::hash_password(&secret) {
		Ok(hash) => hash,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot hash secret: {error}"));
			return ExitCode::FAILURE;
		}
	};
	// The store is read again: a sign-in may have rehashed the credential while
	// the question was open, and the class must follow the hash on disk now.
	let mut store = match open_known(config, account, label) {
		Ok(store) => store,
		Err(code) => return code,
	};
	// The class follows the credential to its new hash: bound to the new one
	// before the store changes, the old binding dropped after it.
	let old = store
		.for_account(account)
		.iter()
		.find(|app| app.label == label)
		.map(|app| crate::evidence::bindings::app_password_key(&app.hash));
	let new = crate::evidence::bindings::app_password_key(&hash);
	if let Some(old) = &old
		&& let Err(error) = crate::evidence::bindings::update(&config.data_dir, |bindings| {
			if let Some(class) = bindings.credentials.get(old).copied() {
				bindings.credentials.insert(new.clone(), class);
			}
		}) {
		crate::cli::style::error(format_args!("carrying the class over: {error}"));
		return ExitCode::FAILURE;
	}
	if let Err(error) = store.rotate(account, label, hash) {
		// The new binding was written before the store changed. The store did
		// not change, so the binding is taken back: it must not name a hash that
		// was never stored. The old binding stays.
		if let Some(old) = &old
			&& let Err(undo) = crate::evidence::bindings::update(&config.data_dir, |bindings| {
				if bindings.credentials.contains_key(old) {
					bindings.credentials.remove(&new);
				}
			}) {
			crate::cli::style::error(format_args!("taking back the class binding: {undo}"));
		}
		let code = crate::cli::exit::for_store_error(&error);
		crate::cli::style::error(error);
		return code;
	}
	if let Some(old) = &old
		&& let Err(error) = crate::evidence::bindings::update(&config.data_dir, |bindings| {
			bindings.credentials.remove(old);
		}) {
		crate::cli::style::error(format_args!("dropping the old class binding: {error}"));
	}
	let waited = crate::cli::account::reload::wait(
		&config.data_dir.join("app_passwords.toml"),
		&mut crate::cli::style::stderr(),
	);
	report.line(format_args!(
		"replaced the secret of app password \"{label}\" for {account}"
	));
	report.line(format_args!("secret (shown once): {secret}"));
	let mut fields = fields;
	fields["secret"] = secret.into();
	report.change("rotate", true, fields, Some(waited.into()))
}

/// Give `account`'s app password `label` the name `new_label`.
fn rename(
	config: &Config,
	(account, label): (&str, &str),
	new_label: &str,
	dry_run: bool,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	if let Some(problem) = crate::util::label_rule::problem(new_label) {
		return crate::cli::exit::refused(problem);
	}
	let mut store = match open_known(config, account, label) {
		Ok(store) => store,
		Err(code) => return code,
	};
	let taken = store
		.for_account(account)
		.iter()
		.any(|app| app.label == new_label);
	let unchanged = label == new_label;
	if taken && !unchanged {
		return crate::cli::exit::refused(format!(
			"{account} already has an app password \"{new_label}\""
		));
	}
	let fields = serde_json::json!({
		"account": account, "label": new_label, "previous_label": label,
	});
	let mut report = crate::cli::json_out::Report::new(out, json);
	if dry_run {
		report.line(format_args!(
			"would rename app password \"{label}\" of {account} to \"{new_label}\""
		));
		let mut object = crate::cli::json_out::change_object("rename", false, fields, None);
		object["result"] = "dry-run".into();
		return report.object(object);
	}
	if !unchanged && let Err(error) = store.rename(account, label, new_label) {
		let code = crate::cli::exit::for_store_error(&error);
		crate::cli::style::error(error);
		return code;
	}
	report.line(format_args!(
		"renamed app password \"{label}\" of {account} to \"{new_label}\""
	));
	report.change("rename", !unchanged, fields, None)
}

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
	let mut store = match AppPasswordStore::open(&config.data_dir) {
		Ok(store) => store,
		Err(error) => {
			crate::cli::style::error(format_args!("opening app-password store: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let known = store
		.list()
		.iter()
		.any(|(owner, name, _, _, _)| owner.eq_ignore_ascii_case(account) && name == label);
	if !known {
		return crate::cli::exit::refused(crate::directory_store::StoreError::NotFound(format!(
			"{}/{label}",
			account.to_ascii_lowercase()
		)));
	}
	let question = format!("Revoke app password \"{label}\" for \"{account}\"? [y/N]");
	if let Err(code) =
		crate::cli::prompt::confirm_destructive("app-password-revoke", &question, yes)
	{
		return code;
	}
	match store.remove(account, label) {
		Ok(()) => {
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

#[cfg(test)]
mod tests;

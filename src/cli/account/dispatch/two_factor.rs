//! `epistle account 2fa …`: the dispatcher over the two-factor reads and
//! mutators.

use std::path::Path;
use std::process::ExitCode;

use crate::cli::account::{
	RecoverySubcommand, TwoFactorArgs, TwoFactorSubcommand, prepare, two_factor_disable,
	two_factor_enroll, two_factor_recovery_regenerate, two_factor_show,
};
use crate::cli::{prompt, style};
use crate::config::Config;
use crate::directory_store::AccountStore;

/// Run `epistle account 2fa …` against the dynamic store. The mutator
/// refuses a static account with the config-edit hint before any TOTP
/// action runs, mirroring the rest of the umbrella.
pub(in crate::cli::account) fn dispatch_two_factor(
	args: TwoFactorArgs,
	config_path: &Path,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let store = match prepare(config_path, two_factor_name(&args.action)) {
		Ok(store) => store,
		Err(code) => return code,
	};
	match args.action {
		TwoFactorSubcommand::Show { name, json: leaf } if leaf || json => {
			crate::cli::account::json::two_factor(&store, &name, out)
		}
		TwoFactorSubcommand::Show { name, .. } => two_factor_show(&store, &name, out),
		TwoFactorSubcommand::Disable { name, yes } => {
			// With the key the records of the secret are found and removed. A
			// key that cannot be read does not stop the factor being removed.
			let crypto = Config::load(config_path)
				.ok()
				.and_then(|config| crate::storage::MessageCrypto::from_full_config(&config).ok());
			let store = match crypto {
				Some(crypto) => store.with_crypto(crypto),
				None => store,
			};
			two_factor_disable(&store, &name, yes, out, json)
		}
		TwoFactorSubcommand::Enroll { name } => {
			let (config, store) = match sealing(store, config_path) {
				Ok(opened) => opened,
				Err(code) => return code,
			};
			let Some(secret) = crate::totp::new_secret() else {
				style::error("system CSPRNG unavailable");
				return ExitCode::FAILURE;
			};
			let issuer = config.domains.first().map(String::as_str).unwrap_or("mail");
			let read_code = || {
				let mut input = prompt::stdin();
				match prompt::secret_line("code", &mut input) {
					prompt::Secret::Read(code) => Some(code),
					_ => None,
				}
			};
			two_factor_enroll(&store, &name, issuer, &secret, read_code, out, json)
		}
		TwoFactorSubcommand::Recovery {
			action: RecoverySubcommand::Regenerate { name, yes },
		} => {
			let (_, store) = match sealing(store, config_path) {
				Ok(opened) => opened,
				Err(code) => return code,
			};
			two_factor_recovery_regenerate(&store, &name, yes, out, json)
		}
	}
}

/// `store` with the at-rest key of the configuration, which a new or an
/// enrolled secret needs.
fn sealing(store: AccountStore, config_path: &Path) -> Result<(Config, AccountStore), ExitCode> {
	let config = Config::load(config_path).map_err(|error| {
		style::error(error);
		ExitCode::FAILURE
	})?;
	let crypto = crate::cli::util::message_crypto(&config)?;
	Ok((config, store.with_crypto(crypto)))
}

/// The account name from any 2fa sub-action. The dispatcher above uses
/// it as the canonical "is this a static account" check before any
/// mutator or read runs.
fn two_factor_name(action: &TwoFactorSubcommand) -> &str {
	match action {
		TwoFactorSubcommand::Show { name, .. }
		| TwoFactorSubcommand::Disable { name, .. }
		| TwoFactorSubcommand::Enroll { name }
		| TwoFactorSubcommand::Recovery {
			action: RecoverySubcommand::Regenerate { name, .. },
		} => name,
	}
}

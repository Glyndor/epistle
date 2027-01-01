//! The commands that read or write the stored mail through the message
//! crypto: `export`, `import` and `verify`. Split from `mod.rs`, which keeps
//! the exhaustive match over `Command`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::cli::term::live;
use crate::cli::util::message_crypto;
use crate::cli::{export, import, style, verify};
use crate::config::Config;
use crate::directory_store::account_layout::command_root;
use crate::util::path_component::AccountName;

pub(super) fn export(config: &Path, account: String, maildir: Option<PathBuf>) -> ExitCode {
	match Config::load(config) {
		Ok(config) => match message_crypto(&config) {
			Ok(crypto) => {
				// Before any output is made: a link to a retired or another
				// holder's folder ends here, with no file written.
				let Ok(parsed) = AccountName::new(&account) else {
					style::error(format_args!(
						"exporting: invalid account name \"{account}\""
					));
					return ExitCode::FAILURE;
				};
				if let Err(error) = command_root(&config.data_dir, &parsed) {
					style::error(format_args!("exporting: {error}"));
					return ExitCode::FAILURE;
				}
				live::run(
					&format!("export {account}"),
					false,
					|mut out| match maildir {
						Some(dir) => export::run_maildir(&config.data_dir, &account, &crypto, &dir),
						None => export::run(&config.data_dir, &account, &crypto, &mut out),
					},
				)
			}
			Err(code) => code,
		},
		Err(error) => {
			style::error(error);
			ExitCode::FAILURE
		}
	}
}

pub(super) fn import(
	config: &Path,
	account: String,
	maildir: Option<PathBuf>,
	json: bool,
) -> ExitCode {
	match Config::load(config) {
		Ok(config) => match message_crypto(&config) {
			Ok(crypto) => {
				let limit = import::limit_from_config(&config);
				match maildir {
					Some(dir) => import::run_maildir(
						&config.data_dir,
						&account,
						&crypto,
						&dir,
						json,
						limit,
						&mut std::io::stdout().lock(),
					),
					None => import::run(
						&config.data_dir,
						&account,
						&crypto,
						std::io::stdin().lock(),
						json,
						limit,
						&mut std::io::stdout().lock(),
					),
				}
			}
			Err(code) => code,
		},
		Err(error) => {
			style::error(error);
			ExitCode::FAILURE
		}
	}
}

pub(super) fn verify(config: &Path, json: bool) -> ExitCode {
	match Config::load(config) {
		Ok(config) => match message_crypto(&config) {
			Ok(crypto) => live::run("verify", json, |mut out| {
				let checked = verify::run(&config.data_dir, &crypto, json, &mut out);
				match verify::usage::correct(&config) {
					Ok(()) => checked,
					Err(why) => {
						style::error(why);
						ExitCode::FAILURE
					}
				}
			}),
			Err(code) => code,
		},
		Err(error) => {
			style::error(error);
			ExitCode::FAILURE
		}
	}
}

//! `epistle backup` and its actions.

use std::path::Path;
use std::process::ExitCode;

use crate::cli::backup::{self, BackupCli};
use crate::cli::style;

use super::with_config;

/// Run `epistle backup`. Without an action the archive is written, as `create`
/// does.
pub(super) fn backup(config: &Path, action: Option<BackupCli>) -> ExitCode {
	let out = || std::io::stdout().lock();
	match action {
		None => create(config, None),
		Some(BackupCli::Create { encrypt_to }) => create(config, encrypt_to.as_deref()),
		Some(BackupCli::Keygen { out: path, json }) => backup::keygen(&path, json, &mut out()),
		Some(BackupCli::Verify { identity, json }) => {
			let identity = match identity.as_deref().map(backup::Identity::load).transpose() {
				Ok(identity) => identity,
				Err(error) => {
					style::error(error);
					return ExitCode::FAILURE;
				}
			};
			backup::verify(
				crate::cli::prompt::stdin(),
				identity.as_ref(),
				json,
				&mut out(),
			)
		}
	}
}

fn create(config: &Path, encrypt_to: Option<&Path>) -> ExitCode {
	with_config(config, |config| {
		backup::run_to(
			config,
			encrypt_to,
			&mut std::io::stdout().lock(),
			&mut style::stderr(),
		)
	})
}

//! Keep an offline operation inside one shared store lease, before it loads
//! crypto. Serve and tenant-key migration own their longer-lived guards.

use super::{Command, Config};
use crate::cli::{archive, backup::BackupCli, legacy::Legacy};
use crate::storage::lock::FileLock;
use crate::util::path_component::{BY_ID, is_container};

pub(super) fn guard(command: &Command) -> Result<Option<FileLock>, String> {
	let path = match command {
		// A new key pair and a check of an archive on stdin open no store.
		Command::Backup {
			action: Some(BackupCli::Keygen { .. } | BackupCli::Verify { .. }),
			..
		} => return Ok(None),
		Command::Import { config, .. }
		| Command::Export { config, .. }
		| Command::Backup { config, .. }
		| Command::Restore { config, .. }
		| Command::Verify { config, .. }
		| Command::Account { config, .. }
		| Command::AppPassword { config, .. }
		| Command::ApiKey { config, .. }
		| Command::Domain { config, .. }
		| Command::Alias { config, .. }
		| Command::Suppression { config, .. }
		| Command::Masked { config, .. }
		| Command::Audit { config, .. }
		| Command::Queue { config, .. }
		| Command::Warmup { config, .. }
		| Command::Deliverability { config, .. }
		| Command::Learning { config, .. }
		| Command::ReportAbuse { config, .. }
		| Command::Search { config, .. } => config,
		Command::Storage {
			config,
			action:
				crate::cli::storage::blobs::StorageCli::Blobs { .. }
				| crate::cli::storage::blobs::StorageCli::Cleanup,
			..
		} => config,
		// The rotation rewrites the API key, app password and account stores.
		Command::Rotate {
			config,
			all: true,
			dry_run: false,
			..
		}
		| Command::Rotate {
			config,
			accounts_only: true,
			dry_run: false,
			..
		} => config,
		Command::Migrate(args) => &args.config,
		Command::Archive { action, .. } => match action {
			archive::Subcommand::List { config, .. }
			| archive::Subcommand::Restore { config, .. }
			| archive::Subcommand::Purge { config, .. } => config,
		},
		Command::Legacy(action) => match action {
			Legacy::Accounts { config, .. }
			| Legacy::AccountAdd { config, .. }
			| Legacy::AccountRemove { config, .. }
			| Legacy::AppPasswordCreate { config, .. }
			| Legacy::AppPasswords { config, .. }
			| Legacy::AppPasswordRevoke { config, .. }
			| Legacy::ApiKeyCreate { config, .. }
			| Legacy::ApiKeys { config, .. }
			| Legacy::ApiKeyRevoke { config, .. } => config,
		},
		// Every other command is named here, so a new `Command` variant does not compile
		// until someone decides whether it needs the lease. Do not turn this back into a
		// wildcard.
		//
		// Hold their own longer lived guard: `serve`, and `storage tenant-keys` (migration).
		Command::Serve { .. } | Command::Storage { .. } => return Ok(None),
		// Never open the mail store: keys, documents printed from the configuration, DNS and
		// TLS checks, status, the stack, and the commands that only read or write
		// configuration or operational state outside the encrypted mail files.
		Command::MtaStsServe { .. }
		| Command::ConfigCheck { .. }
		| Command::DkimKeygen { .. }
		| Command::StorageKeygen { .. }
		| Command::OauthKeygen { .. }
		| Command::VerifyDns { .. }
		| Command::DnsRecords { .. }
		| Command::Mobileconfig { .. }
		| Command::SrvRecords { .. }
		| Command::Autoconfig { .. }
		| Command::Autodiscover { .. }
		| Command::Delivery { .. }
		| Command::Panel { .. }
		| Command::Evidence { .. }
		| Command::Ban { .. }
		| Command::TokenHash { .. }
		| Command::Reports { .. }
		| Command::Local { .. }
		| Command::Init { .. }
		| Command::Limits { .. }
		| Command::Dns { .. }
		| Command::Srs { .. }
		| Command::Rotate { .. }
		| Command::Webhook { .. }
		| Command::Updates { .. }
		| Command::Alert { .. }
		| Command::Relay { .. }
		| Command::Secret { .. }
		| Command::Service { .. }
		| Command::Status { .. }
		| Command::Check { .. }
		| Command::Antispam { .. }
		| Command::Attachments { .. }
		| Command::Stack { .. }
		| Command::Db { .. }
		| Command::Dkim { .. }
		| Command::Tls { .. }
		| Command::Probe { .. }
		| Command::Completions { .. }
		| Command::MoveSubids { .. }
		| Command::Manpages { .. } => return Ok(None),
	};
	let config = Config::load(path).map_err(|error| error.to_string())?;
	// `account purge-trace` deletes by the absence of an account, so no
	// writer and no server may create one while it runs: it takes the store
	// exclusively and the server has to be stopped. So does a restore over moved
	// account folders, which undoes and makes the links a server reads through.
	let lease = match command {
		Command::Account {
			action: crate::cli::account::Subcommand::PurgeTrace { .. },
			..
		} => FileLock::store_exclusive(&config.data_dir).map_err(|error| {
			format!(
				"account purge-trace needs the server stopped and no other offline write running: {error}"
			)
		}),
		Command::Restore { dry_run: false, .. }
			if is_container(&config.data_dir.join("accounts"), BY_ID) =>
		{
			FileLock::store_exclusive(&config.data_dir).map_err(|error| {
				format!(
					"restore needs the server stopped and no other offline write running: {error}"
				)
			})
		}
		_ => FileLock::store_shared(&config.data_dir).map_err(|error| error.to_string()),
	};
	lease.map(Some)
}

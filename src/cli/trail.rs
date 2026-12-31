//! The audit trail a command that changes state writes to.

use std::path::Path;
use std::process::ExitCode;

use crate::cli::style;
use crate::config::Config;
use crate::directory_store::{AccountId, AccountStore};

/// Install the audit log and the key account pseudonyms are made with, as the
/// server has them. The line of a change goes to the audit file only.
pub(crate) fn open(config: &Config) -> std::io::Result<()> {
	crate::storage::audit_log::install(&config.data_dir, config.audit.keep_days);
	warn_only();
	crate::log_id::init_for_command(&config.data_dir)
}

/// Show on stderr what keeps the audit line from being as it should: the file
/// that cannot be written, the key that cannot be had. Nothing else. A
/// command that already set up its log output keeps it.
fn warn_only() {
	use tracing_subscriber::layer::SubscriberExt;
	use tracing_subscriber::util::SubscriberInitExt;
	let only = tracing_subscriber::filter::Targets::new()
		.with_target("epistle::storage::audit_log", tracing::Level::WARN)
		.with_target("epistle::log_id", tracing::Level::WARN);
	let _ = tracing_subscriber::registry()
		.with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
		.with(only)
		.try_init();
}

/// [`open`], reporting a failure to the operator.
pub(crate) fn install(config: &Config) -> Result<(), ExitCode> {
	open(config).map_err(|error| {
		style::error(format_args!("cannot open the log pseudonym key: {error}"));
		ExitCode::FAILURE
	})
}

/// [`install`] for a command that holds only the path of its configuration.
pub(crate) fn install_from(config_path: &Path) -> Result<(), ExitCode> {
	let config = Config::load(config_path).map_err(|error| {
		style::error(error);
		ExitCode::FAILURE
	})?;
	install(&config)
}

/// The identifier the account `name` holds, for a command that opens no
/// account store of its own.
pub(crate) fn identifier(config: &Config, name: &str) -> Option<AccountId> {
	AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.ok()?
	.account_id(name)
}

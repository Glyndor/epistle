//! Runtime setup, tracing, and process exit status.

use super::{Config, ServeRole, serve};
use std::process::ExitCode;

/// Run the server with a validated configuration, as `role`.
pub fn run(config: Config, role: ServeRole) -> ExitCode {
	run_from(config, role, None)
}

/// [`run`] for a configuration read from `path`: the health routes name it.
pub fn run_from(config: Config, role: ServeRole, path: Option<std::path::PathBuf>) -> ExitCode {
	// Declared before the runtime so background writers stop before this drops. The
	// certificates role does not open the mail store, so it takes no lease.
	let _store = if matches!(role, ServeRole::Certs) {
		None
	} else {
		match crate::storage::lock::FileLock::store_shared(&config.data_dir) {
			Ok(guard) => Some(guard),
			Err(error) => {
				crate::cli::style::error(error);
				return ExitCode::FAILURE;
			}
		}
	};
	let runtime = match tokio::runtime::Runtime::new() {
		Ok(runtime) => runtime,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot start async runtime: {error}"));
			return ExitCode::FAILURE;
		}
	};
	// Initialise tracing inside the runtime so the OTLP batch exporter (if any)
	// can spawn its background task. The provider is held for a clean shutdown.
	let _guard = runtime.enter();
	let otel_provider = crate::cli::trace::init_tracing(&config);

	let result = match role {
		ServeRole::Certs => runtime.block_on(super::certs::serve(config)),
		ServeRole::All | ServeRole::Mail => runtime.block_on(serve(config, role, path)),
	};

	// Flush any buffered spans to the collector before exiting.
	if let Some(provider) = otel_provider
		&& let Err(error) = provider.shutdown()
	{
		tracing::warn!(%error, "otel provider shutdown failed");
	}
	match result {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			crate::cli::style::error(error);
			ExitCode::FAILURE
		}
	}
}

/// The tables of the configuration the certificates role never reads: the
/// accounts and their password hashes, the API token hash, the OAuth
/// configuration, the storage key and the DKIM key paths. Their validation
/// opens files that container does not mount (the `[database]` password, the
/// OAuth signing key), and giving it those tables would hand it credentials
/// it does not use.
const NOT_FOR_CERTS: [&str; 6] = ["database", "accounts", "api", "storage", "oauth", "dkim"];

/// Load the configuration `role` runs with: strictly, as every command that
/// acts on the data does, and for the certificates role without the tables
/// it never reads.
pub fn load(path: &std::path::Path, role: ServeRole) -> Result<Config, crate::config::ConfigError> {
	match role {
		ServeRole::Certs => Config::load_without(path, &NOT_FOR_CERTS),
		ServeRole::All | ServeRole::Mail => Config::load(path),
	}
}

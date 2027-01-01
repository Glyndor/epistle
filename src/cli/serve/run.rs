//! Runtime setup, tracing, and process exit status.

use super::{Config, ServeRole, serve};
use std::os::fd::AsFd;
use std::process::ExitCode;

/// Run the server with a validated configuration, as `role`.
pub fn run(config: Config, role: ServeRole) -> ExitCode {
	run_from(config, role, None)
}

/// [`run`] for a configuration read from `path`: the health routes name it.
pub fn run_from(config: Config, role: ServeRole, path: Option<std::path::PathBuf>) -> ExitCode {
	// A database move that was cut short is not finished, and the mail server
	// does not start on the new major before the next `db upgrade` has put the
	// old one back and moved it again.
	if !matches!(role, ServeRole::Certs)
		&& crate::cli::db_upgrade::marker::present(&config.data_dir)
	{
		crate::cli::style::error(format_args!(
			"a database upgrade was cut short; run `sudo epistle db upgrade` to finish it before the mail server starts"
		));
		return ExitCode::FAILURE;
	}
	// Declared before the runtime so background writers stop before this drops. The
	// certificates role does not open the mail store, so it takes no lease.
	let store = if matches!(role, ServeRole::Certs) {
		None
	} else {
		match super::store_lease::StoreLease::take(&config.data_dir) {
			Ok(lease) => Some(std::sync::Arc::new(lease)),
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
	crate::cli::trace::init_tracing(&config);
	crate::webdav::tz::set_default_timezone(&config.calendar.default_timezone);
	if let Some(handed) = HANDED.get() {
		report(handed);
	}

	let result = match role {
		ServeRole::Certs => runtime.block_on(super::certs::serve(config)),
		ServeRole::All | ServeRole::Mail => {
			runtime.block_on(serve(config, role, path, store.clone()))
		}
	};

	match result {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			crate::cli::style::error(error);
			ExitCode::FAILURE
		}
	}
}

/// What the start gave away, kept until the log is set up.
static HANDED: std::sync::OnceLock<crate::storage::owner::Handed> = std::sync::OnceLock::new();

fn report(handed: &crate::storage::owner::Handed) {
	if handed.count > 0 {
		tracing::info!(
			handed = handed.count,
			"files and folders an earlier start left to root were given to the service user"
		);
	}
	for line in &handed.left {
		tracing::warn!("{line}");
	}
}

/// For a root process told to drop to the user of `[privileges]`: give that
/// user what earlier starts left to root, then work under their filesystem
/// identity from here on, while there is one thread. Anything else does
/// nothing.
fn work_as_service_user(
	data_dir: &std::path::Path,
	privileges: &crate::config::Privileges,
) -> std::io::Result<()> {
	use crate::storage::owner;

	// SAFETY: geteuid takes no arguments and cannot fail.
	let euid = unsafe { libc::geteuid() };
	if euid != 0 {
		return Ok(());
	}
	let user = Some(crate::privdrop::ids(privileges)?);
	let Some(owner) = owner::Owner::decide(euid, user) else {
		return Ok(());
	};
	// The operator's own link is followed once, here.
	let real = owner::follow_operator_link(data_dir, owner.uid, owner.gid)?;
	if std::fs::canonicalize(&real).is_ok_and(|path| path.parent().is_none()) {
		return Err(std::io::Error::other(
			"data_dir must not be the root directory",
		));
	}
	let root = match owner::open_data_dir(&real)? {
		Some(root) => root,
		// Made here, while its parent may be root's alone, and given below.
		None => {
			std::fs::create_dir_all(&real)?;
			owner::open_data_dir(&real)?
				.ok_or_else(|| std::io::Error::other("the data directory was removed"))?
		}
	};
	owner::real_places(root.as_fd(), &real)?;
	// Before anything changes: a start that could not read the mail says so.
	let group = privileges
		.group
		.clone()
		.unwrap_or_else(|| owner.gid.to_string());
	let names = format!("{}:{group}", privileges.user);
	if let Some(refusal) = owner::foreign_mail(root.as_fd(), &real, owner.uid, &names)? {
		return Err(std::io::Error::other(refusal));
	}
	let handed = owner::hand_over(&owner, root.as_fd(), &real, 0, owner::fchown)?;
	crate::privdrop::identity::enter(owner.uid, owner.gid, data_dir)?;
	owner::can_write(&owner, &handed.unowned)?;
	let _ = HANDED.set(handed);
	Ok(())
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
		ServeRole::All | ServeRole::Mail => {
			Config::load_in_two_steps(path, |data_dir, privileges| {
				work_as_service_user(data_dir, privileges).map_err(|error| {
					crate::config::ConfigError::Invalid(format!(
						"cannot prepare the data directory for the service user: {error}"
					))
				})
			})
		}
	}
}

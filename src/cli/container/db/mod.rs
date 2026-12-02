//! Run database administration where the compose stack's socket is mounted.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};
use std::str::FromStr;

use crate::cli::{Command, status::CheckArea};
use crate::config::Config;

fn database_config(command: &Command) -> Option<&Path> {
	match command {
		Command::Ban { config, .. }
		| Command::Learning { config, .. }
		| Command::Check {
			config,
			area: CheckArea::Db,
			..
		}
		| Command::Account {
			config,
			action:
				crate::cli::account::Subcommand::Remove { .. }
				| crate::cli::account::Subcommand::PurgeTrace { .. },
			..
		}
		| Command::Legacy(crate::cli::legacy::Legacy::AccountRemove { config, .. }) => Some(config),
		_ => None,
	}
}

/// How the stack-side epistle is started.
#[derive(Clone, Copy)]
enum Launch {
	/// `podup exec` into the running `mail` container.
	Exec,
	/// `podup run` of a one-off `mail` container that does not start `serve`:
	/// the image, user and mounts of `mail`, with the server stopped.
	Maintenance,
}

/// The database socket the configuration names, when the stack has one:
/// `None` when there is no database, no stack, or no socket URL.
fn database_socket(config: &Config) -> Result<Option<PathBuf>, String> {
	let Some(database) = &config.database else {
		return Ok(None);
	};
	if !crate::cli::init::compose_file_path(&config.data_dir).is_file() {
		return Ok(None);
	}
	let options = sqlx::postgres::PgConnectOptions::from_str(&database.url)
		.map_err(|_| "cannot parse the configured PostgreSQL URL".to_string())?;
	Ok(options.get_socket().map(|socket| socket.to_path_buf()))
}

/// `podup exec` of the mail container's epistle with `args`, when the
/// database socket only exists inside the stack; `None` when the database is
/// reachable from here (or there is no stack), so the caller runs locally.
pub(in crate::cli) fn exec_spec(
	config: &Config,
	args: &[OsString],
) -> Result<Option<ProcessCommand>, String> {
	match database_socket(config)? {
		Some(socket) => stack_command(config, &socket, args, Launch::Exec),
		None => Ok(None),
	}
}

/// [`exec_spec`] for a command that needs the server stopped: a one-off
/// container of the `mail` service runs epistle with `args` instead of
/// `serve`, so the mounts the database socket needs are there and no server
/// is.
fn maintenance_spec(config: &Config, args: &[OsString]) -> Result<Option<ProcessCommand>, String> {
	match database_socket(config)? {
		Some(socket) => stack_command(config, &socket, args, Launch::Maintenance),
		None => Ok(None),
	}
}

/// `podup exec` of the mail container's epistle with `args`, when clamd's
/// socket (`[antispam] clamd_socket`) only exists inside the stack; `None`
/// when it is reachable from here or clamd is not configured.
pub(in crate::cli) fn clamd_exec_spec(
	config: &Config,
	args: &[OsString],
) -> Result<Option<ProcessCommand>, String> {
	match &config.antispam.clamd_socket {
		Some(socket) => stack_command(config, socket, args, Launch::Exec),
		None => Ok(None),
	}
}

/// The stack-side command for a Unix socket that does not exist on this
/// host but is mounted in the mail container; `None` when there is no
/// stack or the socket is reachable here.
fn stack_command(
	config: &Config,
	socket: &Path,
	args: &[OsString],
	launch: Launch,
) -> Result<Option<ProcessCommand>, String> {
	let compose = crate::cli::init::compose_file_path(&config.data_dir);
	if !compose.is_file() || socket.exists() {
		return Ok(None);
	}

	// Read the path used by serve rather than repeating the compose mount layout.
	let bytes = std::fs::read(&compose).map_err(|error| format!("cannot read compose: {error}"))?;
	let document: serde_json::Value = serde_json::from_slice(&bytes)
		.map_err(|_| "cannot parse the generated compose file".to_string())?;
	let command = document["services"]["mail"]["command"]
		.as_array()
		.ok_or("the mail service has no command in the compose file")?;
	let config_path = command
		.windows(2)
		.find(|pair| pair[0].as_str() == Some("--config"))
		.and_then(|pair| pair[1].as_str())
		.ok_or("the mail command has no --config path in the compose file")?;
	let prefix: &[&str] = match launch {
		Launch::Exec => &["exec", "-T", "mail", crate::cli::init::HOST_EPISTLE_PATH],
		Launch::Maintenance => &[
			"run",
			"--rm",
			"-i",
			"-T",
			"--entrypoint",
			crate::cli::init::HOST_EPISTLE_PATH,
			"mail",
		],
	};
	let mut child = crate::cli::stack::build_command("podup", &compose, prefix);
	let mut args = args.iter();
	while let Some(arg) = args.next() {
		if arg == "--config" {
			args.next();
		} else if !arg.to_string_lossy().starts_with("--config=") {
			child.arg(arg);
		}
	}
	child.arg("--config").arg(config_path);
	Ok(Some(child))
}

fn require_running_mail(json: &str) -> Result<(), String> {
	let rows: Vec<serde_json::Value> =
		serde_json::from_str(json).map_err(|_| "cannot parse podup ps output".to_string())?;
	if rows
		.iter()
		.any(|row| row["Service"] == "mail" && row["State"] == "running")
	{
		Ok(())
	} else {
		Err("the mail container is not running; run `epistle stack up`".to_string())
	}
}

fn require_stopped_mail(json: &str) -> Result<(), String> {
	let rows: Vec<serde_json::Value> =
		serde_json::from_str(json).map_err(|_| "cannot parse podup ps output".to_string())?;
	if rows
		.iter()
		.any(|row| row["Service"] == "mail" && row["State"] == "running")
	{
		Err("the mail container is running; stop it with `epistle stack stop mail`".to_string())
	} else {
		Ok(())
	}
}

/// Fail early, with a hint, when the mail container is running.
fn ensure_mail_stopped(config: &Config) -> Result<(), String> {
	let compose = crate::cli::init::compose_file_path(&config.data_dir);
	let json = crate::cli::stack::started::ps_json_until(
		"podup",
		&compose,
		std::time::Instant::now() + crate::cli::stack::started::PS_TIMEOUT,
	)?;
	require_stopped_mail(&json)
}

/// Fail early, with a hint, when the mail container is not running.
pub(in crate::cli) fn ensure_mail_running(config: &Config) -> Result<(), String> {
	ensure_mail_running_until(
		config,
		"podup",
		std::time::Instant::now() + crate::cli::stack::started::PS_TIMEOUT,
	)
}

/// [`ensure_mail_running`], cut off at `until`.
pub(in crate::cli) fn ensure_mail_running_until(
	config: &Config,
	podup: &str,
	until: std::time::Instant,
) -> Result<(), String> {
	let compose = crate::cli::init::compose_file_path(&config.data_dir);
	let json = crate::cli::stack::started::ps_json_until(podup, &compose, until)?;
	require_running_mail(&json)
}

pub(in crate::cli) fn reexecute(command: &Command) -> Result<Option<ExitCode>, String> {
	let Some(path) = database_config(command) else {
		return Ok(None);
	};
	let Ok(config) = Config::load(path) else {
		return Ok(None);
	};
	let args = crate::cli::pick::effective_args();
	// `account purge-trace` deletes by the absence of an account, so the
	// server must be stopped: it runs in a one-off container of `mail`,
	// never inside the running one.
	let maintenance = matches!(
		command,
		Command::Account {
			action: crate::cli::account::Subcommand::PurgeTrace { .. },
			..
		}
	);
	let spec = if maintenance {
		maintenance_spec(&config, &args)?
	} else {
		exec_spec(&config, &args)?
	};
	let Some(mut child) = spec else {
		return Ok(None);
	};
	if maintenance {
		ensure_mail_stopped(&config)?;
	} else {
		ensure_mail_running(&config)?;
	}
	let status = child
		.status()
		.map_err(|error| format!("cannot run podup: {error}"))?;
	Ok(Some(ExitCode::from(status.code().unwrap_or(1) as u8)))
}

#[cfg(test)]
mod tests;

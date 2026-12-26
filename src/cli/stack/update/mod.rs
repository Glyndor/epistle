//! `epistle stack update`: bring the stack to what this release's code
//! renders, then restart what needs it.
//!
//! The compose file is rendered again from the existing one and the config
//! (see `init::regenerate`), so a release that adds a service, a secret, a
//! digest or a hardening option reaches installs that ran `epistle init`
//! with an older release. The difference is shown, the file is replaced
//! atomically, and `podup up -d` recreates only the services whose
//! definition changed. The default `mail` and `certs` services run the host's
//! `/usr/bin/epistle`, which the package just replaced, so each is restarted
//! when `up` did not already recreate it, and the update fails unless every
//! one of them the stack has runs the installed version. A custom `mail`
//! image is the operator's: it is pulled before `up`.
//!
//! The legacy `rewrite_default_image` helper lived here; the logic it
//! carried (rewriting a managed image to the build-time CLI version) no
//! longer exists because the default image is the unchanging distroless
//! base.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use serde_json::Value;

use crate::config::{Config, Listener};

/// One podup invocation: the arguments after `podup -f <compose>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Step(pub Vec<String>);

/// What `stack update` will do.
#[derive(Debug)]
pub(super) struct UpdatePlan {
	/// The new compose file, when it differs from the one on disk.
	pub(super) rewrite: Option<String>,
	/// What changed, one line per value under its service name.
	pub(super) diff: Vec<String>,
	/// How the new file was derived.
	pub(super) notes: Vec<String>,
	/// The podup steps, in order.
	pub(super) steps: Vec<Step>,
	/// The services the generated file runs the host's epistle binary in; the
	/// ones that still mount it after the override are restarted and checked.
	pub(super) host_binary: Vec<&'static str>,
	/// The config path the `mail` service serves, which `status` reads.
	pub(super) config_path: std::path::PathBuf,
	/// Whether the new stack runs the panel, which needs its secrets in place
	/// before the compose file is written. Read from the plan and not from the
	/// compose file on disk, which has no panel on the first update after the
	/// package is installed.
	pub(super) panel: bool,
	/// The images the new compose file stops naming, to remove once the
	/// update is verified.
	pub(super) images: super::images::Change,
}

/// The generated file as text. Every writer of it holds the common lock while
/// it reads, so this goes through the reader that refuses a fifo instead of
/// waiting for a writer that may never come and holding the lock while it does.
fn compose_text(compose: &Path) -> Result<String, String> {
	let bytes = crate::cli::init::compose_read::read(compose)?
		.ok_or_else(|| format!("cannot read {}: there is no such file", compose.display()))?;
	String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", compose.display()))
}

/// Read the compose file at `compose`, render it again for an install
/// whose config has `data_dir` and `listeners`, and decide the podup steps.
/// `Err` names what could not be read or understood; nothing is written.
pub(super) fn plan_update(
	compose: &Path,
	data_dir: &Path,
	listeners: &[Listener],
) -> Result<UpdatePlan, String> {
	plan_update_in(
		compose,
		data_dir,
		listeners,
		Path::new(crate::cli::init::PANEL_MANIFEST),
	)
}

/// [`plan_update`], reading the panel package's pin file at `manifest`.
pub(super) fn plan_update_in(
	compose: &Path,
	data_dir: &Path,
	listeners: &[Listener],
	manifest: &Path,
) -> Result<UpdatePlan, String> {
	let existing = compose_text(compose)?;
	let regenerated =
		crate::cli::init::regenerate_in(data_dir, listeners, &existing, None, manifest)?;
	let old: Value = serde_json::from_str(&existing).map_err(|error| error.to_string())?;
	let new: Value = serde_json::from_str(&regenerated.text).map_err(|error| error.to_string())?;
	let managed = new
		.get("x-epistle-managed-image")
		.and_then(Value::as_bool)
		.unwrap_or(false);
	let steps = if managed {
		vec![step(&["up", "-d"])]
	} else {
		vec![step(&["pull"]), step(&["up", "-d"])]
	};
	let host_binary = if managed {
		["mail", "certs"]
			.into_iter()
			.filter(|service| new["services"].get(*service).is_some())
			.collect()
	} else {
		Vec::new()
	};
	let changed = regenerated.text != existing;
	Ok(UpdatePlan {
		diff: if changed {
			compose_diff(&old, &new)
		} else {
			Vec::new()
		},
		rewrite: changed.then_some(regenerated.text),
		notes: regenerated.notes,
		steps,
		host_binary,
		config_path: regenerated.config_path,
		panel: regenerated.panel,
		images: super::images::change(&old, &new),
	})
}

/// What changed between two compose documents, one line per changed value
/// under the service it belongs to (`clamav: image "a" -> "b"`), plus
/// `<service>: added` / `removed`. Objects are walked; arrays and scalars
/// are compared whole.
pub(super) fn compose_diff(old: &Value, new: &Value) -> Vec<String> {
	let mut lines = Vec::new();
	let services = |value: &Value| value["services"].as_object().cloned().unwrap_or_default();
	let (old_services, new_services) = (services(old), services(new));
	let mut names: Vec<&String> = old_services.keys().chain(new_services.keys()).collect();
	names.sort();
	names.dedup();
	for name in names {
		match (old_services.get(name), new_services.get(name)) {
			(None, Some(_)) => lines.push(format!("{name}: added")),
			(Some(_), None) => lines.push(format!("{name}: removed")),
			(Some(before), Some(after)) => {
				for change in changes("", before, after) {
					lines.push(format!("{name}: {change}"));
				}
			}
			(None, None) => {}
		}
	}
	let rest = |value: &Value| {
		let mut map = value.as_object().cloned().unwrap_or_default();
		map.remove("services");
		Value::Object(map)
	};
	for change in changes("", &rest(old), &rest(new)) {
		// `volumes.b added {}` reads as `volumes.b: added {}`.
		lines.push(change.replacen(' ', ": ", 1));
	}
	lines
}

/// The changed leaves under `path`, as `<path> <old> -> <new>`,
/// `<path> added <new>` or `<path> removed (was <old>)`.
fn changes(path: &str, old: &Value, new: &Value) -> Vec<String> {
	let join = |key: &str| {
		if path.is_empty() {
			key.to_string()
		} else {
			format!("{path}.{key}")
		}
	};
	match (old, new) {
		(Value::Object(before), Value::Object(after)) => {
			let mut keys: Vec<&String> = before.keys().chain(after.keys()).collect();
			keys.sort();
			keys.dedup();
			keys.into_iter()
				.flat_map(|key| match (before.get(key), after.get(key)) {
					(Some(a), Some(b)) => changes(&join(key), a, b),
					(None, Some(b)) => vec![format!("{} added {b}", join(key))],
					(Some(a), None) => vec![format!("{} removed (was {a})", join(key))],
					(None, None) => Vec::new(),
				})
				.collect()
		}
		(a, b) if a == b => Vec::new(),
		(a, b) => vec![format!("{path} {a} -> {b}")],
	}
}

/// Run `stack update`: plan, dump the database, write the new compose
/// file and run the podup steps.
pub(super) fn run(config: &Config, compose: &Path, podup: &str) -> ExitCode {
	// `stack resources set` rewrites the same file under the same lock. It
	// is held from the read to the last step, so a limit set meanwhile is
	// neither lost under the new file nor written over the update. The wait
	// for it ends at the common lock's deadline, so a holder elsewhere can
	// not keep this command out of the configuration directory for as long
	// as it lasts. The common lock is held already, so this one is taken
	// after it: the order of the two is the same in every command that
	// takes both, and no two of them wait for each other.
	let lock = crate::storage::locked::lock_path(compose);
	let _held = match crate::cli::compose::lock::acquire(&lock) {
		Ok(held) => held,
		Err(error) => {
			crate::cli::style::error(error);
			return ExitCode::FAILURE;
		}
	};
	let plan = match plan_update(compose, &config.data_dir, &config.listeners) {
		Ok(plan) => plan,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot update {}: {error}", compose.display()));
			return ExitCode::FAILURE;
		}
	};
	// The socket unit can be listening while `podman system service` is
	// still starting, as it is right after an upgrade or a boot. Nothing has
	// changed yet, so a service that never answers stops the update here.
	if !super::retry::wait_for_api(&super::socket::socket_path(), super::retry::API_WAIT) {
		crate::cli::style::error(format_args!(
			"Podman's API at {} did not answer within {} s; nothing was changed",
			super::socket::socket_path().display(),
			super::retry::API_WAIT.as_secs()
		));
		return ExitCode::FAILURE;
	}
	let mut host = Live {
		config,
		compose,
		podup,
		database: plan_has_database(compose),
		certs: plan_has_certs(compose),
		config_path: &plan.config_path,
	};
	match execute::execute(&mut host, &plan) {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			crate::cli::style::error(format_args!("stack update failed: {error}"));
			ExitCode::FAILURE
		}
	}
}

/// How long `mail` may take to report healthy after the restart: its
/// healthcheck starts after 30 s and runs every 30 s, so this leaves room
/// for several failed probes before the update is called failed.
const HEALTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Whether the compose file on disk has a `db` service. Read the same way, so
/// a fifo at the path is skipped over instead of waited on with the lock held.
fn plan_has_database(compose: &Path) -> bool {
	crate::cli::init::compose_read::read(compose)
		.ok()
		.flatten()
		.and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
		.is_some_and(|value| value["services"].get("db").is_some())
}

/// Whether the compose file on disk runs the certificates container. Read the
/// same way, so a fifo at the path is skipped over instead of waited on with
/// the lock held.
fn plan_has_certs(compose: &Path) -> bool {
	crate::cli::stack::certs::runs_certs(compose).unwrap_or(false)
}

/// The real host of an update: podup, the backup code's dump, stderr.
struct Live<'a> {
	config: &'a Config,
	compose: &'a Path,
	podup: &'a str,
	database: bool,
	certs: bool,
	config_path: &'a Path,
}

impl execute::UpdateHost for Live<'_> {
	fn has_database(&self) -> bool {
		self.database && self.config.database.is_some()
	}

	fn dump(&mut self) -> Result<Vec<u8>, String> {
		let database = self
			.config
			.database
			.as_ref()
			.ok_or("the config has no [database]")?;
		crate::cli::backup::collect_dump(database, &self.config.data_dir)
			.map_err(|error| error.to_string())
	}

	fn keep_dump(&mut self, sql: &[u8]) -> Result<std::path::PathBuf, String> {
		let name = format!("pre-{}", env!("CARGO_PKG_VERSION"));
		super::dumps::keep_attempt(
			&self.config.data_dir,
			&name,
			sql,
			std::time::SystemTime::now(),
		)
		.map_err(|error| error.to_string())
	}

	fn earlier_dump(&self) -> Option<std::path::PathBuf> {
		super::dumps::pending(
			&self.config.data_dir,
			&format!("pre-{}-", env!("CARGO_PKG_VERSION")),
		)
	}

	fn discard_dumps(&mut self) -> Result<usize, String> {
		// The attempt ends before its dumps go, so no later update reuses one
		// that outlives this call.
		super::dumps::end_attempt(&self.config.data_dir).map_err(|error| error.to_string())?;
		super::dumps::remove_update(&self.config.data_dir).map_err(|error| error.to_string())
	}

	fn discard_images(
		&mut self,
		change: &super::images::Change,
	) -> Result<super::images::Outcome, String> {
		super::images::discard(&mut super::images::Podman, change)
	}

	fn harden_database(&mut self) -> Result<bool, String> {
		crate::cli::db::harden::run(self.compose)
	}

	fn mail_unprotected(&self) -> bool {
		// A compose file written before this release carries `certs` but no
		// read-only mount of its configuration directory in `mail`, so `mail`
		// can still write data_dir under it.
		let Ok(Some(bytes)) = crate::cli::init::compose_read::read(self.compose) else {
			return false;
		};
		let Ok(document) = serde_json::from_slice::<Value>(&bytes) else {
			return false;
		};
		if document["services"].get("certs").is_none() {
			return false;
		}
		let folder = crate::cli::init::certs_config::dir(&self.config.data_dir);
		!document["services"]["mail"]["volumes"]
			.as_array()
			.is_some_and(|mounts| {
				mounts.iter().any(|mount| {
					mount["source"].as_str().map(Path::new) == Some(folder.as_path())
						&& mount["read_only"].as_bool() == Some(true)
				})
			})
	}

	fn prepare_keys(&mut self, panel: bool) -> Result<Vec<String>, String> {
		crate::cli::init::prepare_keys_for_update(
			&self.config.data_dir,
			self.config_path,
			self.has_database(),
			super::certs::runs_certs(self.compose)?,
			panel,
		)
	}

	fn write_compose(&mut self, text: &str) -> Result<(), String> {
		let dumps = super::dumps::dir(&self.config.data_dir);
		super::dumps::ensure_dir(&self.config.data_dir)
			.map_err(|error| format!("cannot create {}: {error}", dumps.display()))?;
		crate::storage::write_secret(self.compose, text.as_bytes())
			.map_err(|error| format!("cannot write {}: {error}", self.compose.display()))
	}

	fn podup(&mut self, step: &[String]) -> Result<(), String> {
		let args: Vec<&str> = step.iter().map(String::as_str).collect();
		let label = format!("`podup {}`", args.join(" "));
		super::retry::with_retries(
			|| super::retry::run_tee(super::build_command(self.podup, self.compose, &args)),
			|| super::retry::wait_for_api(&super::socket::socket_path(), super::retry::API_WAIT),
			|line| {
				let _ = writeln!(crate::cli::style::stderr(), "epistle: {line}");
			},
		)
		.map_err(|error| format!("{label} failed: {error}"))
	}

	fn wait_healthy(&mut self, service: &str) -> Result<(), String> {
		super::health::wait_healthy(self.podup, self.compose, service, HEALTH_TIMEOUT)
	}

	fn started_at(&mut self, service: &str) -> Result<Option<i64>, String> {
		super::started::service_started_at(self.podup, self.compose, service)
	}

	fn running_version(&mut self, service: &str, path: &str) -> Result<String, String> {
		super::started::service_version(self.podup, self.compose, service, path)
	}

	fn host_binary_services(
		&mut self,
		candidates: &[&'static str],
	) -> Result<Vec<(&'static str, String)>, String> {
		super::started::host_binary_services(self.podup, self.compose, candidates)
	}

	fn runs_certs(&self) -> bool {
		self.certs
	}

	fn wait_steady(&mut self, service: &str) -> Result<(), String> {
		let upness = crate::cli::stack::certs::upness(
			self.podup,
			self.compose,
			service,
			crate::cli::stack::certs::STEADY,
		);
		if upness.is_up() {
			return Ok(());
		}
		Err(format!(
			"{}; `epistle stack logs {service}` says why",
			upness.why(service)
		))
	}

	fn failing_areas(&mut self, areas: &[crate::cli::status::CheckArea]) -> Vec<(String, String)> {
		crate::cli::status::failing(self.config_path, areas)
			.unwrap_or_else(|error| vec![("status".to_string(), error)])
	}

	fn log(&mut self, line: &str) {
		let _ = writeln!(crate::cli::style::stderr(), "epistle: {line}");
	}
}

fn step(parts: &[&str]) -> Step {
	Step(parts.iter().map(|part| part.to_string()).collect())
}

mod execute;

#[cfg(test)]
mod tests;

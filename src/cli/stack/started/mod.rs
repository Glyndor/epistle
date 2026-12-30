//! When a service of the compose stack last started and which version it
//! runs, for `epistle status` and `stack update`. Bounded: it asks `podup`
//! and never touches the Podman socket setup that `epistle stack` repairs.

use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::{build_command, compose_path};
use crate::cli::status::parse_rfc3339;

mod mounts;
pub(in crate::cli) use mounts::host_binary_services;

/// What `podup ps` is reported to have done when it ran out of time.
const TIMED_OUT: &str = "podup ps timed out";

/// How long `podup ps` may take before it is abandoned.
pub(in crate::cli) const PS_TIMEOUT: Duration = Duration::from_secs(5);

/// How long `stack update` waits for each answer about a service. Longer than
/// [`PS_TIMEOUT`]: a failed answer fails the update, on a host that is busy
/// right after recreating containers.
const UPDATE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct Row {
	#[serde(rename = "Service")]
	service: String,
	#[serde(rename = "StartedAt", default)]
	started_at: Option<serde_json::Value>,
}

/// Epoch seconds at which the `mail` container started.
///
/// `Ok(None)` when the installation has no compose stack (the start time is
/// then not observable); `Err` carries the reason it could not be read.
pub(in crate::cli) fn mail_started_at(data_dir: &Path, podup: &str) -> Result<Option<i64>, String> {
	let compose = compose_path(data_dir);
	if !compose.exists() {
		return Ok(None);
	}
	started_at_with(podup, &compose, PS_TIMEOUT).map(Some)
}

fn started_at_with(podup: &str, compose: &Path, timeout: Duration) -> Result<i64, String> {
	parse_started(&ps_json_with(podup, compose, timeout)?)
}

pub(in crate::cli) fn ps_json_with(
	podup: &str,
	compose: &Path,
	timeout: Duration,
) -> Result<String, String> {
	ps_json_until(podup, compose, Instant::now() + timeout).map_err(|error| {
		if error == TIMED_OUT {
			format!("podup ps timed out after {}s", timeout.as_secs())
		} else {
			error
		}
	})
}

/// `podup ps --format json`, killed with what it started at `until`, and its
/// output collected within that time too.
pub(in crate::cli) fn ps_json_until(
	podup: &str,
	compose: &Path,
	until: Instant,
) -> Result<String, String> {
	let mut command = build_command(podup, compose, &["ps", "--format", "json"]);
	let (status, bytes) =
		crate::cli::status::bounded::output_until(&mut command, until).map_err(|error| {
			if error.contains("over") {
				TIMED_OUT.to_string()
			} else {
				format!("podup ps: {error}")
			}
		})?;
	if !status.success() {
		return Err(format!("podup ps exited with {status}"));
	}
	Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The `mail` row's `StartedAt`, as an RFC 3339 string or epoch seconds.
fn parse_started(json: &str) -> Result<i64, String> {
	parse_service_started(json, "mail")?
		.ok_or_else(|| "the mail service is not running".to_string())
}

/// The `StartedAt` of `service`, or `Ok(None)` when it has no row.
fn parse_service_started(json: &str, service: &str) -> Result<Option<i64>, String> {
	let rows: Vec<Row> = serde_json::from_str(json).map_err(|error| {
		crate::storage::unparsable::unparsable(
			"the podup ps output",
			crate::storage::unparsable::json_place(&error),
		)
	})?;
	let Some(row) = rows.into_iter().find(|row| row.service == service) else {
		return Ok(None);
	};
	match row.started_at {
		Some(serde_json::Value::Number(number)) => number
			.as_i64()
			.map(Some)
			.ok_or_else(|| "StartedAt is not a whole number".to_string()),
		Some(serde_json::Value::String(text)) => parse_rfc3339(&text)
			.map(Some)
			.ok_or_else(|| "StartedAt is not a timestamp".to_string()),
		_ => Err("podup does not report when the container started".to_string()),
	}
}

/// Epoch seconds at which `service` started, or `Ok(None)` when it has no
/// container.
pub(in crate::cli) fn service_started_at(
	podup: &str,
	compose: &Path,
	service: &str,
) -> Result<Option<i64>, String> {
	parse_service_started(&ps_json_with(podup, compose, UPDATE_TIMEOUT)?, service)
}

/// The version the epistle binary bound at `path` in the running `service`
/// reports. The mount keeps the file the container started with, so a binary
/// replaced on the host since then does not show here.
pub(in crate::cli) fn service_version(
	podup: &str,
	compose: &Path,
	service: &str,
	path: &str,
) -> Result<String, String> {
	let mut command = build_command(podup, compose, &["exec", "-T", service, path, "--version"]);
	let (status, bytes) = crate::cli::status::bounded::output_until_showing_stderr(
		&mut command,
		Instant::now() + UPDATE_TIMEOUT,
	)
	.map_err(|error| format!("podup exec {service}: {error}"))?;
	if !status.success() {
		return Err(format!("podup exec {service} exited with {status}"));
	}
	parse_version(&String::from_utf8_lossy(&bytes))
}

/// The version in the `epistle <version>` line `--version` prints.
fn parse_version(output: &str) -> Result<String, String> {
	output
		.lines()
		.find_map(|line| line.trim().strip_prefix("epistle "))
		.map(|version| version.trim().to_string())
		.ok_or_else(|| "the binary did not report its version".to_string())
}

#[cfg(test)]
mod tests;

//! Which services still mount the host's epistle binary once the operator's
//! `compose.override.yaml` is merged into the generated file, and where in the
//! container each one binds it. An override can take the mount out or move it
//! to another path, and then restarting the service and asking it for its
//! version has to use the path the binary is actually at.

use std::path::Path;
use std::time::Instant;

use serde_json::Value;

use super::UPDATE_TIMEOUT;
use crate::cli::init::HOST_EPISTLE_PATH;
use crate::cli::stack::build_command;

/// Of `candidates`, the services whose merged definition mounts the host's
/// epistle binary, with the path inside the container where it is bound, in
/// the order of `candidates`.
pub(in crate::cli) fn host_binary_services(
	podup: &str,
	compose: &Path,
	candidates: &[&'static str],
) -> Result<Vec<(&'static str, String)>, String> {
	let mut command = build_command(podup, compose, &["config", "--format", "json"]);
	let (status, bytes) =
		crate::cli::status::bounded::output_until(&mut command, Instant::now() + UPDATE_TIMEOUT)
			.map_err(|error| format!("podup config: {error}"))?;
	if !status.success() {
		return Err(format!("podup config exited with {status}"));
	}
	parse_host_binary_mounts(&String::from_utf8_lossy(&bytes), candidates)
}

/// The candidates whose `volumes` bind the host binary, and the path each one
/// binds it at. A volume counts when its source is the host binary, whatever
/// its target; a different source on the same path does not.
pub(super) fn parse_host_binary_mounts(
	json: &str,
	candidates: &[&'static str],
) -> Result<Vec<(&'static str, String)>, String> {
	let value: Value =
		serde_json::from_str(json).map_err(|error| format!("podup config output: {error}"))?;
	let services = value
		.get("services")
		.and_then(Value::as_object)
		.ok_or_else(|| "podup config output has no services".to_string())?;
	Ok(candidates
		.iter()
		.copied()
		.filter_map(|service| {
			let targets = services
				.get(service)
				.map(host_binary_targets)
				.unwrap_or_default();
			bound_path(&targets).map(|path| (service, path))
		})
		.collect())
}

/// The targets of the volumes of a service definition that take the host
/// binary as their source.
fn host_binary_targets(service: &Value) -> Vec<String> {
	service
		.get("volumes")
		.and_then(Value::as_array)
		.map(|volumes| volumes.iter().filter_map(host_binary_target).collect())
		.unwrap_or_default()
}

/// The target of one volume entry, in short (`source:target[:mode]`) or long
/// form, when its source is the host binary and it has a target.
fn host_binary_target(volume: &Value) -> Option<String> {
	let (source, target) = match volume {
		Value::String(text) => {
			let mut parts = text.split(':');
			(parts.next()?, parts.next()?)
		}
		Value::Object(fields) => (
			fields.get("source")?.as_str()?,
			fields.get("target")?.as_str()?,
		),
		_ => return None,
	};
	(source == HOST_EPISTLE_PATH && !target.is_empty()).then(|| target.to_string())
}

/// The path the binary is bound at: the host path when one of the mounts
/// binds it there, otherwise the first mount's target.
fn bound_path(targets: &[String]) -> Option<String> {
	targets
		.iter()
		.find(|target| target.as_str() == HOST_EPISTLE_PATH)
		.or_else(|| targets.first())
		.cloned()
}

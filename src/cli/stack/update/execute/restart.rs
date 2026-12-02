//! The services that run the host's epistle binary: a container keeps the
//! file it started with, so an update is only done when each one started
//! again and runs the installed version.

use super::UpdateHost;
use crate::cli::init::HOST_EPISTLE_PATH;

/// The candidates that still mount the host binary once the operator's
/// override is merged in, each with the path the binary is bound at there. A
/// definition that cannot be read keeps them all, at the host path, so a
/// service is never left unchecked by accident.
pub(super) fn mounting(
	host: &mut impl UpdateHost,
	candidates: &[&'static str],
) -> Vec<(&'static str, String)> {
	if candidates.is_empty() {
		return Vec::new();
	}
	match host.host_binary_services(candidates) {
		Ok(kept) => {
			for service in candidates {
				if !kept.iter().any(|(name, _)| name == service) {
					host.log(&format!(
						"{service} does not mount {HOST_EPISTLE_PATH} in the merged compose definition, so the update does not restart it for the new binary or check its version"
					));
				}
			}
			kept
		}
		Err(error) => {
			host.log(&format!(
				"cannot tell which services mount {HOST_EPISTLE_PATH} ({error}); checking all of them"
			));
			candidates
				.iter()
				.map(|&service| (service, HOST_EPISTLE_PATH.to_string()))
				.collect()
		}
	}
}

/// A service, the path its host binary is bound at, and when it had started
/// before the update touched the stack.
pub(super) type Before = (&'static str, String, Result<Option<i64>, String>);

/// Read when each service started, before the podup steps. A failed read is
/// kept: such a service is restarted, since nothing shows `up` recreated it.
pub(super) fn started_before(
	host: &mut impl UpdateHost,
	services: &[(&'static str, String)],
) -> Vec<Before> {
	services
		.iter()
		.map(|(service, path)| (*service, path.clone(), host.started_at(service)))
		.collect()
}

/// Restart each service that `up` left running as it was. `podup ps` lists
/// running containers, so one with no row before and a row now was started by
/// `up`, which mounts the host binary again.
pub(super) fn restart_unrecreated(
	host: &mut impl UpdateHost,
	before: &[Before],
) -> Result<(), String> {
	for (service, _, was) in before {
		let now = host.started_at(service);
		let started_now = match (was, &now) {
			(Ok(None), Ok(Some(_))) => true,
			(Ok(Some(was)), Ok(Some(now))) => was != now,
			_ => false,
		};
		if !started_now {
			host.log(&format!(
				"{service} was not recreated; restarting it so it runs the installed binary"
			));
			host.podup(&["restart".to_string(), (*service).to_string()])?;
		}
	}
	Ok(())
}

/// Restart each service whose configuration file the update rewrote, when
/// `up` did not recreate it: the container reads the file at start only.
pub(super) fn restart_for_config(
	host: &mut impl UpdateHost,
	before: &[Before],
) -> Result<(), String> {
	for (service, _, was) in before {
		let now = host.started_at(service);
		let started_now = match (was, &now) {
			(Ok(None), Ok(Some(_))) => true,
			(Ok(Some(was)), Ok(Some(now))) => was != now,
			_ => false,
		};
		if !started_now {
			host.log(&format!(
				"{service} was not recreated and its configuration changed; restarting it"
			));
			host.podup(&["restart".to_string(), (*service).to_string()])?;
		}
	}
	Ok(())
}

/// Fail unless each service started during this update and runs `installed`
/// from the path the binary is bound at.
pub(super) fn verify(
	host: &mut impl UpdateHost,
	before: &[Before],
	installed: &str,
) -> Result<(), String> {
	for (service, path, was) in before {
		let Some(now) = host.started_at(service)? else {
			return Err(format!("{service} is not running"));
		};
		if matches!(was, Ok(Some(was)) if *was == now) {
			return Err(format!("{service} was not restarted by this update"));
		}
		let running = host.running_version(service, path)?;
		if running != installed {
			return Err(format!(
				"{service} runs epistle {running}, and the installed version is {installed}"
			));
		}
	}
	Ok(())
}

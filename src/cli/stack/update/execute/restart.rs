//! The services that run the host's epistle binary: a container keeps the
//! file it started with, so an update is only done when each one started
//! again and runs the installed version.

use super::UpdateHost;

/// A service and when it had started before the update touched the stack.
pub(super) type Before = (&'static str, Result<Option<i64>, String>);

/// Read when each service started, before the podup steps. A failed read is
/// kept: such a service is restarted, since nothing shows `up` recreated it.
pub(super) fn started_before(host: &mut impl UpdateHost, services: &[&'static str]) -> Vec<Before> {
	services
		.iter()
		.map(|&service| (service, host.started_at(service)))
		.collect()
}

/// Restart each service that `up` left running as it was. `podup ps` lists
/// running containers, so one with no row before and a row now was started by
/// `up`, which mounts the host binary again.
pub(super) fn restart_unrecreated(
	host: &mut impl UpdateHost,
	before: &[Before],
) -> Result<(), String> {
	for (service, was) in before {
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

/// Fail unless each service started during this update and runs `installed`.
pub(super) fn verify(
	host: &mut impl UpdateHost,
	before: &[Before],
	installed: &str,
) -> Result<(), String> {
	for (service, was) in before {
		let Some(now) = host.started_at(service)? else {
			return Err(format!("{service} is not running"));
		};
		if matches!(was, Ok(Some(was)) if *was == now) {
			return Err(format!("{service} was not restarted by this update"));
		}
		let running = host.running_version(service)?;
		if running != installed {
			return Err(format!(
				"{service} runs epistle {running}, and the installed version is {installed}"
			));
		}
	}
	Ok(())
}

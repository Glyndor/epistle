//! `updates`: whether a newer release exists, from what the last check
//! recorded. Nothing is asked over the network here.

use std::time::UNIX_EPOCH;

use super::Ctx;
use super::report::{AreaReport, Level};
use crate::updates::state::State;
use crate::updates::task::SECURITY_GRACE;
use crate::updates::{CURRENT, standing};

/// Without a successful check for this long the area warns.
const STALE_AFTER: u64 = 14 * 86_400;

#[cfg(test)]
mod tests;

pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	let config = match ctx.loaded() {
		Ok(config) => config,
		Err(report) => return report,
	};
	if !config.updates.check {
		return AreaReport::ok("the update check is off");
	}
	let now = ctx
		.now
		.duration_since(UNIX_EPOCH)
		.map(|since| since.as_secs())
		.unwrap_or(0);
	match crate::updates::state::load(&config.data_dir) {
		Ok(state) => verdict(&state, CURRENT, now),
		Err(error) => AreaReport::single(
			Level::Warn,
			format!("cannot read what the last update check found: {error}"),
		),
	}
}

/// The verdict for a server of version `current`. A security release out for a
/// week fails and a check that has not succeeded for two weeks warns. While the
/// latest check has no answer that can be trusted, nothing reads as up to date.
/// A list older than 180 days reads as unknown, since it cannot show that
/// nothing is newer.
fn verdict(state: &State, current: &str, now: u64) -> AreaReport {
	let found = state.index.as_ref().map(|index| standing(index, current));
	let newer = found
		.as_ref()
		.filter(|found| found.available)
		.and_then(|found| {
			let latest = found.latest.as_ref()?;
			let security = if found.security.is_some() {
				" (fixes a security problem)"
			} else {
				""
			};
			Some(format!(
				"a release exists: {latest}{security}, this server runs {current}; see `epistle updates check`"
			))
		});
	let overdue = found
		.as_ref()
		.and_then(|found| found.security_since)
		.is_some_and(|since| now.saturating_sub(since) > SECURITY_GRACE);
	if overdue && let Some(newer) = &newer {
		return AreaReport::fail(newer.clone());
	}
	let last = state.checked_at.or(state.failing_since);
	if let Some(last) = last.filter(|last| now.saturating_sub(*last) >= STALE_AFTER) {
		let since = format!("could not check since {}", crate::clock::rfc3339(last));
		return AreaReport::single(
			Level::Warn,
			match newer {
				Some(newer) => format!("{since}; {newer}"),
				None => since,
			},
		);
	}
	if let (None, Some(since)) = (&newer, state.failing_since) {
		return AreaReport::ok(format!(
			"unknown: the release list could not be read or trusted since {}",
			crate::clock::rfc3339(since)
		));
	}
	match newer {
		Some(newer) => AreaReport::single(Level::Warn, newer),
		None => match &state.index {
			Some(index) if state.checked_at.is_some() && index.too_old(now) => {
				AreaReport::ok(format!(
					"unknown: the release list is from {}, too old to say that no newer release exists",
					index.date
				))
			}
			Some(index) if state.checked_at.is_some() => AreaReport::ok(format!(
				"up to date: {current} is the newest release in the list of {}",
				index.date
			)),
			_ => AreaReport::ok("no update check has succeeded yet"),
		},
	}
}

//! The server's own check, once a day at a minute it picked at random. What it
//! finds is logged and kept for `epistle status`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};

use super::state::{self, State};
use super::{CURRENT, Source, check, standing};
use crate::config::Config;

const DAY: u64 = 86_400;

/// A check made less than this ago, before a restart, counts for the day.
const AGAIN_AFTER: u64 = 23 * 3600;

/// How long a security release is out before `status` fails.
pub(crate) const SECURITY_GRACE: u64 = 7 * DAY;

/// The wait before the state file is first written: by then the server has
/// dropped its privileges, so the file belongs to the service account.
const SETTLE: Duration = Duration::from_secs(60);

/// Whether a server with `config` checks. `epistle local` holds everything
/// outbound, this request included.
pub(crate) fn scheduled(config: &Config) -> bool {
	config.updates.check && !config.hold_outbound
}

/// Start the daily check; `None`, and no connection ever, when it is off.
/// Nothing here waits for the network: the task asks on its own.
pub(crate) fn spawn(config: &Config) -> Option<tokio::task::JoinHandle<()>> {
	if !scheduled(config) {
		return None;
	}
	// Building the client reads the certificates of the host.
	let built = crate::util::blocking::may_block(|| Source::release(&config.updates.url));
	let source = match built {
		Ok(source) => source,
		Err(error) => {
			tracing::warn!(%error, "the update check cannot start");
			return None;
		}
	};
	Some(tokio::spawn(run(config.data_dir.clone(), source)))
}

async fn run(data_dir: PathBuf, source: Source) {
	tokio::time::sleep(SETTLE).await;
	let minute = state::update(&data_dir, |state| {
		*state.minute.get_or_insert_with(random_minute)
	})
	.unwrap_or_else(|error| {
		tracing::warn!(%error, "the update check cannot keep its state");
		random_minute()
	});
	loop {
		tokio::time::sleep(Duration::from_secs(until(minute, unix_now()))).await;
		once(&data_dir, &source, unix_now()).await;
	}
}

/// The turn of one day: the check, unless one was made already, and the log
/// line about a newer release, which also follows from an index of an earlier
/// day.
pub(crate) async fn once(data_dir: &Path, source: &Source, now: u64) {
	let recently = state::load(data_dir)
		.ok()
		.and_then(|state| state.attempted_at)
		.and_then(|at| now.checked_sub(at))
		.is_some_and(|age| age < AGAIN_AFTER);
	if !recently && let Err(failure) = check(data_dir, source, now).await {
		tracing::warn!(%failure, "no new release index; the previous answer stays");
	}
	match state::load(data_dir) {
		Ok(found) => report(&found),
		Err(error) => tracing::warn!(%error, "cannot read what the update check found"),
	}
}

/// Say in the log that a newer release exists, and louder that it fixes a
/// security problem.
fn report(state: &State) {
	let Some(index) = &state.index else {
		return;
	};
	let standing = standing(index, CURRENT);
	let Some(latest) = standing.latest.filter(|_| standing.available) else {
		return;
	};
	if standing.security.is_some() {
		tracing::warn!(
			%latest,
			current = CURRENT,
			"a newer release fixes a security problem; see `epistle updates check`"
		);
	} else {
		tracing::info!(
			%latest,
			current = CURRENT,
			"a newer release exists; see `epistle updates check`"
		);
	}
}

pub(crate) fn until(minute: u32, now: u64) -> u64 {
	let target = u64::from(minute % 1440) * 60;
	let today = now % DAY;
	if target > today {
		target - today
	} else {
		DAY - today + target
	}
}

fn random_minute() -> u32 {
	let mut bytes = [0u8; 4];
	if SystemRandom::new().fill(&mut bytes).is_err() {
		return 0;
	}
	u32::from_le_bytes(bytes) % 1440
}

/// Unix seconds now.
pub(crate) fn unix_now() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|since| since.as_secs())
		.unwrap_or(0)
}

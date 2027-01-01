//! The periodic pass that writes the identifier marker of an account whose
//! directory appeared while the server runs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::directory_store::AccountStore;
use crate::shutdown::Drain;

/// How often the pass runs.
const EVERY: Duration = Duration::from_secs(60);

/// How long after the start the first pass runs.
const FIRST: Duration = Duration::from_secs(5);

/// How often a failing pass is logged; the passes in between stay quiet.
const LOG_EVERY: Duration = Duration::from_secs(3600);

/// Run [`AccountStore::mark_new_directories`] every minute, the first pass
/// about five seconds after the start. The passes run one after another, so
/// two never overlap, and the loop ends when the server starts to drain.
pub(in crate::cli::serve) fn spawn_account_markers(store: Arc<AccountStore>, drain: Arc<Drain>) {
	tokio::spawn(async move {
		let first = tokio::time::Instant::now() + FIRST;
		let mut ticker = tokio::time::interval_at(first, EVERY);
		ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
		let mut logged_at: Option<Instant> = None;
		loop {
			tokio::select! {
				() = drain.started() => return,
				_ = ticker.tick() => {}
			}
			let pass = Arc::clone(&store);
			let outcome = tokio::task::spawn_blocking(move || pass.mark_new_directories()).await;
			let failure = match outcome {
				Ok(Ok(_)) => None,
				Ok(Err(error)) => Some(error.to_string()),
				Err(error) => Some(error.to_string()),
			};
			if let Some(error) = failure
				&& logged_at.is_none_or(|at| at.elapsed() >= LOG_EVERY)
			{
				tracing::warn!(
					%error,
					"the account identifier markers of new directories could not be written; the next pass tries again"
				);
				logged_at = Some(Instant::now());
			}
		}
	});
}

//! Bayesian corpus startup wiring, split out so `src/cli/serve/tasks/mod.rs` stays
//! under the line limit.

use std::sync::Arc;

use crate::config::Config;

/// Open the Bayesian store over `pool` and start the one training worker
/// of the process. `None` without a database. A corpus key that cannot
/// be read or created stops the start (fail closed).
pub fn open_bayes(
	config: &Config,
	pool: &Option<sqlx::PgPool>,
	crypto: &crate::storage::MessageCrypto,
	metrics: &Arc<crate::metrics::Metrics>,
) -> std::io::Result<
	Option<(
		crate::antispam::corpus::BayesStore,
		crate::antispam::training_queue::TrainingQueue,
	)>,
> {
	let Some(pool) = pool else {
		return Ok(None);
	};
	let store = crate::antispam::corpus::BayesStore::open(pool.clone(), &config.data_dir)
		.inspect_err(|error| eprintln!("error: cannot open bayes corpus key: {error}"))?;
	// A user's move that teaches the corpus also moves the sender's tally,
	// when the reputation screen runs at all.
	let store = if config.antispam.reputation {
		store.with_move_reputation(crate::antispam::reputation::MoveReputation {
			half_life_days: config.antispam.reputation_half_life_days,
			hostname: config.hostname.clone(),
			shared: config
				.antispam
				.reputation_shared_domains
				.iter()
				.map(|domain| domain.to_ascii_lowercase())
				.collect(),
		})
	} else {
		store
	};
	let queue = crate::antispam::training_queue::TrainingQueue::start(
		Arc::new(store.clone()),
		crypto.clone(),
		Arc::clone(metrics),
	);
	Ok(Some((store, queue)))
}

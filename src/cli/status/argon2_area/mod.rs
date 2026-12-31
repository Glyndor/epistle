//! The `argon2` area: the argon2id cost configured for new password hashes
//! (`[auth] argon2_memory_kib`, `argon2_iterations`, `argon2_parallelism`).
//! Informational: it reads the configuration file and never fails or warns,
//! so an operator can see which cost is configured, and which an old hash is
//! raised to at its next sign-in, without reading the file. A running server
//! takes the cost when it starts.

use super::Ctx;
use super::report::{AreaReport, Item, Level};
use crate::smtp::auth::cost::Argon2Cost;

/// Report the argon2id cost configured in `[auth]`.
pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	match ctx.loaded() {
		Ok(config) => summary(config.auth.argon2_cost()),
		Err(report) => report,
	}
}

/// The report for `cost`: always `ok`, one item per parameter.
fn summary(cost: Argon2Cost) -> AreaReport {
	let items = vec![
		Item::new(
			"memory",
			Level::Ok,
			format!("{} KiB ({} MiB)", cost.memory_kib, cost.memory_kib / 1024),
		),
		Item::new("iterations", Level::Ok, cost.iterations.to_string()),
		Item::new("parallelism", Level::Ok, cost.parallelism.to_string()),
	];
	let text = format!(
		"argon2id configured m={} KiB, t={}, p={}; a weaker hash in accounts.toml is rewritten at the next sign-in",
		cost.memory_kib, cost.iterations, cost.parallelism
	);
	AreaReport::from_items(items, text)
}

#[cfg(test)]
mod tests;

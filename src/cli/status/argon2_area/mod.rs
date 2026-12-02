//! The `argon2` area: the argon2id cost new password hashes are written with
//! (`[auth] argon2_memory_kib`, `argon2_iterations`, `argon2_parallelism`).
//! Informational: it reads the configuration and never fails or warns, so an
//! operator can see which cost is in force, and which an old hash is raised
//! to at its next sign-in, without reading the file.

use super::Ctx;
use super::report::{AreaReport, Item, Level};

/// Report the argon2id cost in force.
pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	let config = match ctx.loaded() {
		Ok(config) => config,
		Err(report) => return report,
	};
	let cost = config.auth.argon2_cost();
	let items = vec![
		Item::new(
			"memory",
			Level::Ok,
			format!("{} KiB ({} MiB)", cost.memory_kib, cost.memory_kib / 1024),
		),
		Item::new("iterations", Level::Ok, cost.iterations.to_string()),
		Item::new("parallelism", Level::Ok, cost.parallelism.to_string()),
	];
	let summary = format!(
		"argon2id m={} KiB, t={}, p={}; a weaker stored hash is rewritten at the next sign-in",
		cost.memory_kib, cost.iterations, cost.parallelism
	);
	AreaReport::from_items(items, summary)
}

#[cfg(test)]
mod tests;

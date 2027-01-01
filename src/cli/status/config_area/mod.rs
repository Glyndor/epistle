//! The `config` check: the configuration file loads, as `config-check` does,
//! and the running server is not older than the file ("restart pending").

mod certs_file;
mod orphans;

use super::Ctx;
use super::clock::epoch;
use super::report::{AreaReport, Item, Level};
use crate::cli::stack::started::mail_started_at;

mod uuid_names;

/// Report whether the configuration loaded and whether a restart is pending.
pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	let config = match &ctx.config {
		Ok(config) => config,
		Err(error) => return AreaReport::fail(error.clone()),
	};
	if let Some(why) = &config.validation_error {
		return AreaReport::fail(format!(
			"{} does not pass validation: {why}; `epistle config-check` shows the same, and the other checks ran on the file as it is",
			ctx.path.display()
		));
	}
	let data_dir = config.data_dir.clone();
	let podup = ctx.podup.clone();
	let started = ctx
		.blocking(move || mail_started_at(&data_dir, &podup))
		.await
		.unwrap_or_else(|error| Err(format!("start time lookup failed: {error}")));
	let modified = std::fs::metadata(&ctx.path)
		.and_then(|meta| meta.modified())
		.map(epoch);
	let restart = restart_item(modified.ok(), started);
	let mut summary = match restart.status {
		Level::Ok => format!("{} loads", ctx.path.display()),
		_ => format!("{} loads, restart pending", ctx.path.display()),
	};
	let addresses = address_items(config);
	let shared = addresses
		.iter()
		.filter(|item| item.status != Level::Ok)
		.count();
	match shared {
		0 => {}
		1 => summary.push_str(", 1 address with two owners"),
		n => summary.push_str(&format!(", {n} addresses with two owners")),
	}
	let mut items: Vec<_> = std::iter::once(restart).chain(addresses).collect();
	let uuid_named = uuid_names::items(config);
	if !uuid_named.is_empty() {
		summary.push_str(&format!(
			"; {} account names have the shape of a UUID",
			uuid_named.len()
		));
		items.extend(uuid_named);
	}
	if config
		.api
		.as_ref()
		.is_some_and(|api| api.token_hash.is_none())
	{
		let detail = "no static token configured";
		summary.push_str("; ");
		summary.push_str(detail);
		items.push(Item::new("API token", Level::Ok, detail));
	}
	if config
		.dns
		.iter()
		.any(|dns| dns.token.is_some() || dns.token_env.is_some())
	{
		let detail = "DNS token is inline or supplied through the environment; move it with `epistle dns provider set <provider> --zone <zone> --store-token`, including the provider's other required settings";
		summary.push_str("; ");
		summary.push_str(detail);
		items.push(Item::new("DNS token", Level::Warn, detail));
	}
	for (level, line) in dkim_sharing(config) {
		summary.push_str("; ");
		summary.push_str(&line);
		items.push(Item::new("DKIM keys", level, line));
	}
	if let Some(line) = crate::cli::oauth::advice::notice(config) {
		items.push(Item::new("bearer sign-in", Level::Ok, line));
	}
	for line in crate::cli::oauth::advice::advice(config) {
		summary.push_str("; ");
		summary.push_str(&line);
		items.push(Item::new("bearer sign-in", Level::Warn, line));
	}
	for line in config.srs_notices() {
		let shared = config.srs_domains_on_shared_secret().len();
		summary.push_str(&format!("; {shared} domains share srs_secret"));
		items.push(Item::new("SRS secret", Level::Warn, line));
	}
	for line in &config.adjusted {
		summary.push_str("; ");
		summary.push_str(line);
		items.push(Item::new("adjusted value", Level::Warn, line.clone()));
	}
	for line in crate::cli::secret::notices(config) {
		summary.push_str("; ");
		summary.push_str(&line);
		items.push(Item::new("plaintext secret", Level::Warn, line));
	}
	if let Some(line) = orphans::check(ctx, config, &mut items).await {
		summary.push_str("; ");
		summary.push_str(&line);
	}
	let data_dir = config.data_dir.clone();
	let checked = ctx
		.blocking(move || {
			let mut found = Vec::new();
			let line = orphans::links(&data_dir, &mut found);
			(found, line)
		})
		.await;
	if let Ok((found, Some(line))) = checked {
		items.extend(found);
		summary.push_str("; ");
		summary.push_str(&line);
	}
	let data_dir = config.data_dir.clone();
	let certs = certs_outcome(ctx.blocking(move || certs_file::item(&data_dir)).await);
	if let Some(item) = certs {
		summary.push_str("; ");
		summary.push_str(&item.detail);
		items.push(item);
	}
	AreaReport::from_items(items, summary)
}

/// The certificates item of a check whose blocking task may not have
/// finished: a task that did not finish is a warning, not silence.
fn certs_outcome<E>(result: Result<Option<Item>, E>) -> Option<Item> {
	match result {
		Ok(item) => item,
		Err(_) => Some(Item::new(
			"certificates configuration",
			Level::Warn,
			"the certificates configuration check did not run".to_string(),
		)),
	}
}

/// The DKIM keys that more than one domain signs with. Two owners that
/// publish one public key fail: the server does not start with them. The
/// `[dkim]` key signing several domains is a warning, the state of an
/// install made before each domain had a key of its own.
fn dkim_sharing(config: &crate::config::Config) -> Vec<(Level, String)> {
	let Some(dkim) = &config.dkim else {
		return Vec::new();
	};
	let mut found = Vec::new();
	match crate::dkim::sharing::shared_public_keys(config) {
		Ok(shared) => found.extend(shared.into_iter().map(|line| (Level::Fail, line))),
		Err(error) => found.push((Level::Fail, error)),
	}
	if let Some(line) = dkim.shared_default_warning(&config.domains, &config.domain_aliases) {
		found.push((Level::Warn, line));
	}
	found
}

/// One warning per address two owners claim, the lines the server logs at
/// startup (see `AccountStore::address_collisions`), or a single ok item.
fn address_items(config: &crate::config::Config) -> Vec<Item> {
	let store = crate::directory_store::AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.map(|store| store.with_aliases(config.alias.clone()));
	let collisions = match store {
		Ok(store) => store.address_collisions(),
		Err(error) => {
			let why = format!("skipped: cannot read the account store: {error}");
			return vec![Item::new("addresses", Level::Ok, why)];
		}
	};
	if collisions.is_empty() {
		return vec![Item::new(
			"addresses",
			Level::Ok,
			"every address has one owner",
		)];
	}
	collisions
		.into_iter()
		.map(|line| Item::new("addresses", Level::Warn, line))
		.collect()
}

/// Decide the "restart pending" finding from the file's modification time and
/// the container's start time (both epoch seconds).
fn restart_item(modified: Option<i64>, started: Result<Option<i64>, String>) -> Item {
	let skipped = |why: &str| Item::new("restart", Level::Ok, format!("skipped: {why}"));
	match (modified, started) {
		(_, Err(reason)) => skipped(&reason),
		(_, Ok(None)) => skipped("no compose stack, so the server start time is not observable"),
		(None, Ok(Some(_))) => skipped("cannot read the configuration file's modification time"),
		(Some(modified), Ok(Some(started))) if modified > started => Item::new(
			"restart",
			Level::Warn,
			"restart pending: the configuration changed after the server started",
		),
		(Some(_), Ok(Some(_))) => Item::new(
			"restart",
			Level::Ok,
			"no restart pending: the server started after the last change",
		),
	}
}

#[cfg(test)]
mod tests;

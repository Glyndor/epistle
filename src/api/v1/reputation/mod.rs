//! `GET /api/v1/antispam/reputation`, and `GET` and `DELETE
//! /api/v1/antispam/reputation/{domain}`: the sender reputation tallies, the
//! same ones `epistle antispam reputation` lists, shows and resets.
//!
//! The tallies belong to the server and not to a tenant, so only an
//! unconfined key reaches them: a key confined to domains, or bound to an
//! account, is refused (`403`). `manage:read` lists and shows, `manage:write`
//! resets (both by the default mapping of `/api/v1` routes). A reset removes
//! the tally of one domain and the hourly cap its networks held for it; the
//! tallies of the senders of a shared domain are reset with the CLI.

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};

use super::scope::require_unconfined;
use crate::antispam::reputation::{self, Entry, MAX_LIST, Removed};
use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::audit::{Carried, log_reputation_reset};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};

/// The page size when the caller names none.
const DEFAULT_LIMIT: i64 = 100;

/// The query of `GET /api/v1/antispam/reputation`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
	limit: Option<i64>,
	offset: Option<i64>,
}

/// The database and half-life for a caller that may use the routes.
fn caller(
	state: &ApiState,
	auth: &MatchedAuth,
) -> Result<(Principal, sqlx::PgPool, u32), ApiError> {
	let principal = Principal::for_token(state, auth);
	require_unconfined(&principal, "The sender reputation tallies")?;
	let (pool, half_life) = state.reputation().ok_or_else(|| {
		ApiError::not_found("reputation is not manageable: no [database] is configured")
	})?;
	Ok((principal, pool.clone(), *half_life))
}

/// The answer to a caller whose credential no longer reaches the tallies once
/// the database has been waited for.
fn changed_while_waiting() -> ApiError {
	ApiError::forbidden("The credential changed while the request was waiting; retry the request.")
}

/// A domain named in a path: lower case, and a domain name, not an address.
fn domain_of(path: &str) -> Result<String, ApiError> {
	let domain = path.to_ascii_lowercase();
	if domain.is_empty() || domain.contains('@') {
		return Err(ApiError::value_not_allowed(
			"domain",
			"name a domain; the sender addresses of a shared domain are reset with the command line",
		));
	}
	Ok(domain)
}

/// The JSON of one tally.
fn entry_json(entry: &Entry) -> Value {
	json!({
		"scope": entry.scope,
		"value": entry.value,
		"ham": entry.ham,
		"spam": entry.spam,
		"last_seen": crate::clock::rfc3339_or_epoch(entry.last_seen.max(0) as u64),
	})
}

/// The longest a read or a reset waits for the database, and so the longest
/// a request holds on to it.
const DATABASE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The one reset the server runs at a time. A second one answers busy, as the
/// other bounded work of `/api/v1` does, rather than queueing behind it.
static RESET_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Takes the reset slot, or answers unavailable while another reset runs.
fn take_reset_slot() -> Result<tokio::sync::SemaphorePermit<'static>, ApiError> {
	take_slot(&RESET_SLOT)
}

/// Takes `slot` without waiting, or answers unavailable while it is held.
fn take_slot(slot: &tokio::sync::Semaphore) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
	slot.try_acquire().map_err(|_| {
		ApiError::unavailable(
			"The sender reputation tallies are busy with another reset. Try again shortly.",
		)
	})
}

/// A database failure, said without its detail.
fn unavailable(error: sqlx::Error) -> ApiError {
	tracing::warn!(%error, "reputation tallies unavailable");
	ApiError::unavailable("the sender reputation tallies cannot be read right now")
}

/// Waits for a read of the tallies no longer than `DATABASE_WAIT`: a stalled
/// database answers unavailable, not a request that never ends.
async fn read_within<T>(
	read: impl std::future::Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, ApiError> {
	match tokio::time::timeout(DATABASE_WAIT, read).await {
		Ok(result) => result.map_err(unavailable),
		Err(_) => Err(unavailable(sqlx::Error::PoolTimedOut)),
	}
}

/// `GET /api/v1/antispam/reputation`: one page of the tallies, by scope and
/// value.
pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Query(page): Query<Page>,
) -> Result<Json<Value>, ApiError> {
	let (_, pool, half_life) = caller(&state, &auth)?;
	let limit = page.limit.unwrap_or(DEFAULT_LIMIT);
	if !(1..=MAX_LIST).contains(&limit) {
		return Err(ApiError::field_out_of_range(
			"limit",
			"limit must be between 1 and 500",
		));
	}
	let offset = page.offset.unwrap_or(0);
	if offset < 0 {
		return Err(ApiError::field_out_of_range(
			"offset",
			"offset must not be negative",
		));
	}
	let entries = read_within(reputation::list(&pool, half_life, limit, offset)).await?;
	if !Principal::still_unrestricted(&state, &auth, Scope::ManageRead) {
		return Err(changed_while_waiting());
	}
	let items: Vec<Value> = entries.iter().map(entry_json).collect();
	Ok(Json(json!({ "items": items })))
}

/// `GET /api/v1/antispam/reputation/{domain}`: the tally of one domain.
pub async fn show(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Path(domain): Path<String>,
) -> Result<Json<Value>, ApiError> {
	let (_, pool, half_life) = caller(&state, &auth)?;
	let domain = domain_of(&domain)?;
	let entry = read_within(reputation::show(&pool, half_life, &domain)).await?;
	// Before the 404: whether a tally exists is part of what the key reads.
	if !Principal::still_unrestricted(&state, &auth, Scope::ManageRead) {
		return Err(changed_while_waiting());
	}
	let entry =
		entry.ok_or_else(|| ApiError::not_found("no reputation is recorded for this domain"))?;
	Ok(Json(entry_json(&entry)))
}

/// Waits for a reset of one tally no longer than `within`. A reset that ends
/// in time is logged when it removed a tally or a marker. A reset the wait cuts short
/// drops its transaction, which rolls it back, unless the commit had already
/// gone through; its line says the outcome is `unknown`. Either way the answer
/// is `None`, which the client reads as busy. A reset that was refused inside
/// its transaction answers `Some(None)` and writes no line.
async fn reset_within(
	within: std::time::Duration,
	reset: impl std::future::Future<Output = Result<Option<Removed>, sqlx::Error>>,
	log: impl FnOnce(&str),
) -> Result<Option<Option<Removed>>, sqlx::Error> {
	match tokio::time::timeout(within, reset).await {
		Ok(removed) => {
			let removed = removed?;
			if removed.is_some_and(Removed::any) {
				log("removed");
			}
			Ok(Some(removed))
		}
		Err(_) => {
			log("unknown");
			Ok(None)
		}
	}
}

/// Writes the line of a reset on a blocking thread, and waits for it no longer
/// than `within`. The writer keeps `slot` until it ends, so a writer that
/// outlives the wait is the only one: nothing writes the line a second time,
/// and no other reset starts beside it.
async fn write_within(
	within: std::time::Duration,
	slot: tokio::sync::SemaphorePermit<'static>,
	write: impl FnOnce() + Send + 'static,
) -> Result<(), sqlx::Error> {
	// One at a time under the slot, so it needs no place in the admission,
	// which could refuse it and leave a reset without its line.
	let writer = tokio::task::spawn_blocking(move || {
		let _slot = slot;
		write();
	});
	match tokio::time::timeout(within, writer).await {
		Ok(Ok(())) => Ok(()),
		_ => Err(sqlx::Error::PoolTimedOut),
	}
}

/// `DELETE /api/v1/antispam/reputation/{domain}`: forget the tally of one
/// domain, and the hourly cap its networks held for it.
pub async fn reset(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Extension(ip): Extension<ClientIp>,
	Path(domain): Path<String>,
) -> Result<Json<Value>, ApiError> {
	let (principal, pool, _) = caller(&state, &auth)?;
	let domain = domain_of(&domain)?;
	let slot = take_reset_slot()?;
	let key = principal.key_label().map(str::to_owned);
	let carried = Carried::capture();
	// A client that goes away must not leave a reset without its line, so
	// the change runs on a task of their own. The slot is held until the
	// database work and its line have ended, even when the client has gone.
	let task = tokio::spawn({
		let domain = domain.clone();
		let state = state.clone();
		let auth = auth.clone();
		async move {
			let mut line = None;
			let answer = reset_within(
				DATABASE_WAIT,
				reputation::reset_if(&pool, &domain, || {
					Principal::still_unrestricted(&state, &auth, Scope::ManageWrite)
				}),
				|outcome| line = Some(outcome.to_owned()),
			)
			.await;
			// The line is written on a blocking thread, and the answer waits
			// for it: a reset that is answered as done has its line.
			if let Some(outcome) = line {
				let domain = domain.clone();
				write_within(DATABASE_WAIT, slot, move || {
					carried.run(|| log_reputation_reset(&domain, key.as_deref(), ip.0, &outcome));
				})
				.await?;
			}
			answer
		}
	});
	// The task bounds its database work and its wait for the line, so the
	// request waits for it directly; a task that ran out of time answers busy.
	let removed = task
		.await
		.map_err(|_| ApiError::internal())?
		.map_err(unavailable)?
		.ok_or_else(|| ApiError::unavailable("the sender reputation tallies are busy; try again"))?
		.ok_or_else(changed_while_waiting)?;
	if !removed.any() {
		return Err(ApiError::not_found(
			"no reputation is recorded for this domain",
		));
	}
	Ok(Json(
		json!({ "domain": domain, "removed": removed.tallies }),
	))
}

#[cfg(test)]
mod tests;

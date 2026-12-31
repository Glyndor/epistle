//! `GET /api/v1/dns/verify`.

use std::time::Duration;

use axum::extract::{Query, State};
use axum::{Extension, Json};

use super::{Scope, select, too_many};
use crate::api::Principal;
use crate::api::error::ApiError;
use crate::api::state::{ApiState, MatchedAuth};
use crate::dns::verify::{Plan, report_json, verify as check};

/// Most hosted domains one check covers: each is about a dozen lookups with
/// the generated records, and more when an SPF record has includes of its own,
/// which [`DEADLINE`] bounds.
pub(super) const MOST_DOMAINS: usize = 20;

/// How long a check may run before the route gives up on it.
pub(super) const DEADLINE: Duration = Duration::from_secs(45);

/// What to tell a caller that finds every place for a check taken.
const BUSY_RETRY_SECS: u64 = 5;

pub async fn verify(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Query(query): Query<Scope>,
) -> Result<Json<serde_json::Value>, ApiError> {
	let selection = select(&state, &auth, &query)?;
	too_many(selection.domains.len(), MOST_DOMAINS)?;
	// The place is taken before any lookup starts and given back when the
	// check ends, however it ends. A key confined to domains holds one place
	// at a time, so it cannot leave the other tenants without any.
	let principal = Principal::for_token(&state, &auth);
	let Some(place) = state.try_dns_check(principal.confined_domains()) else {
		return Err(ApiError::rate_limited_with_message(
			"DNS checks are already running. Try again shortly.",
			BUSY_RETRY_SECS,
		));
	};
	let lookup = state.dns_lookup().map_err(|error| {
		tracing::error!(%error, "the system resolver cannot be started");
		ApiError::unavailable("The DNS resolver cannot be started.")
	})?;
	// Only a key with no restriction reaches the mail host.
	let reaches_host = principal.is_unrestricted();
	let finished = tokio::time::timeout(DEADLINE, async {
		// The plan reads key and certificate files, so it is computed off the
		// request's thread.
		// A thread past the deadline cannot be stopped, so it holds the place
		// until it ends, and the lookups then hold it until they end: a
		// stalled disk makes later checks answer 429 instead of piling up plans.
		let (_place, planned) = tokio::task::spawn_blocking(move || {
			let mut planned = Plan::of(&selection.config, &selection.domains, selection.with_host);
			if let Ok(plan) = &mut planned
				&& !reaches_host
			{
				plan.for_domains_only();
			}
			(place, planned)
		})
		.await
		.map_err(|error| {
			tracing::error!(%error, "the DNS records cannot be computed");
			ApiError::internal()
		})?;
		let plan = planned.map_err(|error| {
			tracing::error!(%error, "the DKIM selectors cannot be read");
			ApiError::internal()
		})?;
		Ok::<_, ApiError>(check(&plan, lookup.as_ref()).await)
	})
	.await
	.map_err(|_| ApiError::timed_out("The DNS check did not finish in time."))?;
	let reports = finished?;
	Ok(Json(report_json(&reports)))
}

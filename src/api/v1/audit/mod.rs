//! `/api/v1/audit`: the audit log `[audit] keep_days` keeps, newest first,
//! filtered and paged with a cursor. `epistle audit list` reads it through
//! the same selection.
//!
//! The scope is `audit:read`, which no other scope includes. A key confined to
//! some domains sees the events whose account or domain it reaches; an event
//! with neither is for a key that is not confined. Of an account that is gone
//! it sees only the removal lines, which hold every domain it had.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Query, State};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use super::accounts::store_error;
use crate::api::Principal;
use crate::api::error::ApiError;
use crate::api::state::{ApiState, MatchedAuth};
use crate::directory_store::{HeldAccounts, StoreError};
use crate::storage::audit_log::{self, Invalid, Request, Selection, event_domains};

#[cfg(test)]
mod tests;

/// How many listings read the log at once, each on a blocking thread.
const MAX_CONCURRENT_LISTINGS: usize = 2;

/// The listings in progress across the server.
static LISTINGS: LazyLock<Arc<Semaphore>> =
	LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_LISTINGS)));

/// How long a listing waits for a place before it answers busy, so that a
/// page opened next to another does not see an error.
const LISTING_WAIT: Duration = Duration::from_secs(3);

/// What a caller sees of the log, held as plain data so that the log can be
/// read on a blocking thread.
enum Reach {
	/// Every event.
	All,
	/// The events of these accounts, by pseudonym, and of these domains.
	Confined {
		accounts: HashSet<String>,
		/// The pseudonyms of every account that exists, reached or not.
		live: HashSet<String>,
		domains: Vec<String>,
	},
}

impl Reach {
	/// What `principal` reaches, judged against the accounts held by `held`:
	/// which accounts exist, their identifiers and their addresses all come
	/// from the snapshot the hold keeps still. The copy in memory is not read.
	/// The accounts of the SQL and LDAP directories are not among them: they
	/// hold no identifier, and listing them would query an outside directory at
	/// each request, so their events are not shown to a confined key.
	fn of(principal: &Principal, held: &HeldAccounts<'_>) -> Self {
		if principal.is_unrestricted() {
			return Self::All;
		}
		let mut accounts = HashSet::new();
		let mut live = HashSet::new();
		let mut domains = Vec::new();
		if principal.bound_account().is_none() {
			for (name, addresses, id) in held.accounts_with_ids() {
				let id = id.map(|id| crate::log_id::of(&id));
				live.extend(id.clone());
				// The name-derived pseudonym names the name, not the account: it is
				// one of an account that exists only while that account holds no
				// identifier. A line under it otherwise is about an earlier holder.
				if id.is_none() {
					live.insert(crate::log_id::legacy(&name));
				}
				if !principal.admits_account(&name, &addresses) {
					continue;
				}
				// An account without an identifier is not reached: its name-derived
				// pseudonym could be the one of an earlier holder of the name, maybe of another tenant.
				accounts.extend(id);
			}
			domains = principal.confined_domains().unwrap_or_default().to_vec();
		}
		Self::Confined {
			accounts,
			live,
			domains,
		}
	}

	fn admits(&self, event: &Map<String, Value>) -> bool {
		let Self::Confined {
			accounts,
			live,
			domains,
		} = self
		else {
			return true;
		};
		// For an account that exists, the reach over the account decides: a
		// line can name fewer domains than the account has.
		if let Some(account) = event.get("account").and_then(Value::as_str)
			&& live.contains(account)
		{
			return accounts.contains(account);
		}
		// An account that is gone had the domains its removal lines hold. Any
		// other line of it names at most some of them.
		if event.contains_key("account")
			&& !event
				.get("event")
				.and_then(Value::as_str)
				.is_some_and(crate::api::audit::holds_every_domain)
		{
			return false;
		}
		// As with an account that exists, every domain of an event has to be
		// reached: one with addresses in two tenants is for neither.
		let of_event = event_domains(event);
		!of_event.is_empty()
			&& of_event.iter().all(|domain| {
				domains
					.iter()
					.any(|reached| reached.eq_ignore_ascii_case(domain))
			})
	}
}

fn refused(invalid: Invalid) -> ApiError {
	if invalid.out_of_range {
		ApiError::field_out_of_range(invalid.field, invalid.message)
	} else {
		ApiError::value_not_allowed(invalid.field, invalid.message)
	}
}

/// A store another writer keeps busy is for the caller to try again. One that
/// cannot be parsed is the server's fault here, as a listing sends nothing the
/// store could refuse: the reason goes to the log and not to the answer.
fn held_error(error: StoreError) -> ApiError {
	match error {
		StoreError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => {
			tracing::warn!(%io, "the account store is busy");
			ApiError::unavailable("The account store is busy. Try again shortly.")
		}
		StoreError::Invalid(reason) => {
			tracing::error!(%reason, "the account store cannot be read");
			ApiError::internal()
		}
		other => store_error(other),
	}
}

fn unreadable(error: std::io::Error) -> ApiError {
	tracing::error!(%error, "the audit log cannot be read");
	ApiError::internal()
}

fn stopped(error: tokio::task::JoinError) -> ApiError {
	tracing::error!(%error, "the audit log reader stopped");
	ApiError::internal()
}

/// `GET /api/v1/audit`.
pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Query(request): Query<Request>,
) -> Result<Json<Value>, ApiError> {
	read_page(state, auth, request, Arc::clone(&LISTINGS)).await
}

/// The listing of `list`, taking its places from `listings`. The `account`
/// filter is resolved under the same hold as the authorization, so both read
/// one holder of the name.
async fn read_page(
	state: ApiState,
	auth: MatchedAuth,
	request: Request,
	listings: Arc<Semaphore>,
) -> Result<Json<Value>, ApiError> {
	let today = crate::storage::delivery_log::now_epoch() / 86_400;
	// A request that is not one is refused before anything is waited for.
	Selection::new(&request, today, |_| None).map_err(refused)?;
	if state.audit_keep_days() == 0 {
		return Ok(Json(json!({ "events": [], "skipped": 0, "kept": false })));
	}
	// The place is taken before the blocking step and goes with it, so a
	// cancelled handler gives it back only once the step has ended.
	let permit = match tokio::time::timeout(LISTING_WAIT, listings.acquire_owned()).await {
		Ok(Ok(permit)) => permit,
		_ => {
			return Err(ApiError::unavailable(
				"The audit log is busy. Try again shortly.",
			));
		}
	};
	let data_dir = state.data_dir().to_path_buf();
	let key = state.data_dir().display().to_string();
	let page = tokio::task::spawn_blocking(move || {
		// The permit goes with the reader, not with this handler.
		let _permit = permit;
		// The accounts are held first, and the principal is read under that
		// hold, so the key is judged as it stands when the page is read.
		// A key revoked after this point still gets this page: a request is judged once.
		let held = state
			.store()
			.hold_accounts_within(LISTING_WAIT)
			.map_err(held_error)?;
		crate::pause::at("audit_read_under_lock", &key);
		let principal = Principal::for_token(&state, &auth);
		let reach = Reach::of(&principal, &held);
		let mut selection =
			Selection::new(&request, today, |name| held.id_of(name)).map_err(refused)?;
		// The log ends here for this listing. A line is appended after its change
		// is committed, so one before this mark is judged by a reach as new as it
		// is, and a later one is for the next request.
		selection.end_at(audit_log::end(&data_dir).map_err(unreadable)?);
		// The accounts are not needed for the file scan: they are released now.
		drop(held);
		crate::pause::at("audit_read_after_reach", &key);
		audit_log::page(&data_dir, &selection, |event| reach.admits(event)).map_err(unreadable)
	})
	.await
	.map_err(stopped)??;
	let mut body = json!({ "events": page.events, "skipped": page.skipped, "kept": true });
	if let Some(next) = page.next {
		body["next_cursor"] = next.into();
	}
	Ok(Json(body))
}

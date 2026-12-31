//! `GET /api/v1/deliveries`: page the per-recipient delivery log, newest
//! record first.
//!
//! Authorisation is two-tier: an admin (or the configured static token)
//! sees every record, a restricted key sees only the records tagged with an
//! account it may reach. The reach is the one the common authorization
//! decides, so a key confined to a domain sees the records of the accounts
//! inside that domain and nothing else. Records with no account tag are
//! visible only to admins, the same way `/api/v1/queue` treats unattributed
//! entries. A record also keeps the identifier its account held when it was
//! written: a restricted key does not see the records of an earlier account
//! that held the same name.

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Extension, Query, State};
use serde::{Deserialize, Serialize};

use super::super::Principal;
use super::super::state::{ApiState, MatchedAuth};
use super::accounts::store_error;
use crate::api::error::ApiError;
use crate::directory_store::StoreError;
use crate::directory_store::{AccountId, HeldAccounts, same_owner};
use crate::storage::delivery_log::ReadBound;
use crate::storage::{DEFAULT_DELIVERY_LOG_DAYS, DeliveryLog, DeliveryOutcome, DeliveryRecord};

mod cursor;

/// Hard ceiling on page size: list endpoints are never unbounded.
const MAX_LIMIT: usize = 100;

/// Default `limit` when the caller does not pass one.
const DEFAULT_LIMIT: usize = 50;

#[derive(Deserialize)]
pub struct ListParams {
	recipient: Option<String>,
	account: Option<String>,
	since: Option<String>,
	until: Option<String>,
	/// The `next_cursor` of the page before.
	cursor: Option<String>,
	outcome: Option<String>,
	limit: Option<usize>,
}

/// The page of records returned by `GET /api/v1/deliveries`. Always
/// finite: `entries.len() <= limit`.
#[derive(Serialize)]
pub struct DeliveryPage {
	entries: Vec<DeliveryEntry>,
	/// Pass as `cursor` to fetch the older records; absent on the last page.
	#[serde(skip_serializing_if = "Option::is_none")]
	next_cursor: Option<String>,
}

/// The wire shape of one record. Mirrors the on-disk log shape so a
/// client of either stays the same.
#[derive(Serialize)]
pub struct DeliveryEntry {
	time: u64,
	spool_id: uuid::Uuid,
	account: Option<String>,
	from: String,
	recipient: String,
	outcome: String,
	remote: Option<String>,
	reply: Option<String>,
	attempt: u32,
	extra: BTreeMap<String, String>,
}

pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Query(params): Query<ListParams>,
) -> Result<Json<DeliveryPage>, ApiError> {
	let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
	let principal = crate::api::Principal::for_token(&state, &auth);
	super::scope::require_manage_unless_bound(
		&principal,
		crate::api::api_keys::Scope::ManageRead,
		"The delivery log",
	)?;

	// Reject the call up front when the log is off: no record can be
	// read back, the response would be empty, and the operator should
	// know to enable `[storage] delivery_log_days`.
	let retention = state
		.delivery_log_days()
		.unwrap_or(DEFAULT_DELIVERY_LOG_DAYS);
	if retention == 0 {
		return Err(ApiError::not_found("the delivery log is disabled"));
	}

	let outcome_filter = match params
		.outcome
		.as_deref()
		.map(str::trim)
		.filter(|value| !value.is_empty())
	{
		Some(value) => Some(DeliveryOutcome::parse(value).ok_or_else(|| {
			ApiError::value_not_allowed("outcome", &format!("unknown outcome {value:?}"))
		})?),
		None => None,
	};
	let now = now_epoch();
	let since_epoch = moment("since", params.since.as_deref(), now)?;
	let until_epoch = moment("until", params.until.as_deref(), now)?;
	if since_epoch
		.zip(until_epoch)
		.is_some_and(|(since, until)| since > until)
	{
		return Err(ApiError::value_not_allowed("until", "since is after until"));
	}
	let from = match params.cursor.as_deref() {
		Some(value) => Some(cursor::open(value).ok_or_else(|| {
			ApiError::value_not_allowed("cursor", "the cursor is not one this server issued")
		})?),
		None => None,
	};
	let recipient_filter = params
		.recipient
		.as_deref()
		.map(str::trim)
		.filter(|value| !value.is_empty())
		.map(str::to_string);
	let account_filter = params
		.account
		.as_deref()
		.map(str::trim)
		.filter(|value| !value.is_empty())
		.map(str::to_string);

	let log = DeliveryLog::open(state.data_dir(), retention);
	let window = (since_epoch, until_epoch);
	let directory = state.clone();
	// The read is bounded, and still long enough to leave the runtime. A
	// restricted caller's credential is judged again under the accounts hold,
	// so a key revoked or narrowed while the read waited for that hold is
	// judged as it is then. The accounts it reaches are taken under the same
	// hold, which is given back before the files are read: that one reading
	// narrows the `account` filter and judges every record.
	let page = tokio::task::spawn_blocking(move || {
		let mut principal = Principal::for_token(&directory, &auth);
		let mut scope = Scope::Admin;
		if !principal.is_unrestricted() {
			let held = directory
				.store()
				.hold_accounts_bounded()
				.map_err(busy_or_store_error)?;
			principal = Principal::for_token(&directory, &auth);
			scope = Scope::for_principal(&held, &principal);
		}
		super::scope::require_manage_unless_bound(
			&principal,
			crate::api::api_keys::Scope::ManageRead,
			"The delivery log",
		)?;
		crate::pause::at(
			"delivery_log_reach",
			&directory.data_dir().to_string_lossy(),
		);
		// The caller's own account filter narrows the page, but it cannot widen
		// it: a restricted caller naming an account outside its reach gets the
		// reach's own view, never the other tenant's records.
		let account_filter = match &scope {
			Scope::Admin => account_filter,
			Scope::Tenant { reachable, .. } => {
				account_filter.filter(|account| reachable.contains_key(account))
			}
		};
		log.page(
			limit,
			window,
			from.as_ref(),
			ReadBound::PER_REQUEST,
			|record, stored| {
				match_filters(
					(record, stored),
					&scope,
					account_filter.as_deref(),
					recipient_filter.as_deref(),
					window,
					outcome_filter,
				)
			},
		)
		.map_err(|_| ApiError::internal())
	})
	.await
	.map_err(|_| ApiError::internal())??;
	let next_cursor = match page.next {
		Some(position) => Some(cursor::seal(&position).ok_or_else(ApiError::internal)?),
		None => None,
	};
	let entries = page
		.records
		.into_iter()
		.map(DeliveryEntry::from_record)
		.collect();
	Ok(Json(DeliveryPage {
		entries,
		next_cursor,
	}))
}

/// An accounts lock that stays taken is for the client to try again.
fn busy_or_store_error(error: StoreError) -> ApiError {
	match error {
		StoreError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
			ApiError::unavailable("the account store is busy; try again shortly")
		}
		other => store_error(other),
	}
}

/// A `since` or `until` value as an epoch second; absent or empty is no bound.
fn moment(field: &'static str, value: Option<&str>, now: u64) -> Result<Option<u64>, ApiError> {
	let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
		return Ok(None);
	};
	crate::storage::delivery_log::parse_since(value, now)
		.map_err(|error| ApiError::value_not_allowed(field, &format!("{field} {value:?}: {error}")))
}

fn match_filters(
	(record, stored): (&DeliveryRecord, Option<AccountId>),
	scope: &Scope,
	account: Option<&str>,
	recipient: Option<&str>,
	(since, until): (Option<u64>, Option<u64>),
	outcome: Option<DeliveryOutcome>,
) -> bool {
	// The account tag decides who may read the record. A restricted caller
	// only sees the records of the accounts it may reach, and a record with
	// no tag belongs to no account: it stays with the administrators.
	if let Scope::Tenant { reachable, caller } = scope {
		let Some(tag) = record.account.as_deref() else {
			return false;
		};
		// The name must be one the caller reaches, and the account that held
		// it when the reach was taken the one that wrote the record: a name
		// that has changed hands does not hand its records over. A record with
		// no identifier, or an account with none, is decided by the name alone.
		let Some(holder) = reachable.get(tag) else {
			return false;
		};
		// A caller bound to the account it held when its key was made reads
		// nothing of a name that now belongs to another holder.
		let bound_changed = caller.bound_account().is_some()
			&& !crate::directory_store::same_holder(caller.bound_account_id(), *holder);
		if bound_changed || !same_owner(stored, *holder) {
			return false;
		}
		// The sender of the record must also sit inside the caller's
		// domains, the rule the queue applies.
		if !caller.admits_sender(&record.from) {
			return false;
		}
	}
	if let Some(account) = account
		&& record.account.as_deref() != Some(account)
	{
		return false;
	}
	if let Some(recipient) = recipient
		&& record.recipient != recipient
	{
		return false;
	}
	if let Some(since) = since
		&& record.time < since
	{
		return false;
	}
	if let Some(until) = until
		&& record.time > until
	{
		return false;
	}
	if let Some(outcome) = outcome
		&& record.outcome != outcome
	{
		return false;
	}
	true
}

impl DeliveryEntry {
	/// Build a wire entry from the on-disk record. The conversion is
	/// mechanical: the wire shape is the storage shape, with the enum
	/// rendered as its `as_str()` form.
	fn from_record(record: DeliveryRecord) -> Self {
		Self {
			time: record.time,
			spool_id: record.spool_id,
			account: record.account,
			from: record.from,
			recipient: record.recipient,
			outcome: record.outcome.as_str().to_string(),
			remote: record.remote,
			reply: record.reply,
			attempt: record.attempt,
			extra: record.extra,
		}
	}
}

/// What a caller is allowed to see.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Scope {
	/// An admin or the configured static token: every record, regardless
	/// of the account that produced it.
	Admin,
	/// A restricted caller: only the records tagged with an account it may
	/// reach, each with the identifier its holder had. The accounts are
	/// walked once, before the log is read.
	Tenant {
		reachable: HashMap<String, Option<AccountId>>,
		caller: Box<Principal>,
	},
}

impl Scope {
	fn for_principal(accounts: &HeldAccounts<'_>, principal: &Principal) -> Self {
		if principal.is_unrestricted() {
			return Self::Admin;
		}
		Self::Tenant {
			reachable: accounts
				.every_account()
				.filter(|(name, addresses, _)| principal.admits_account(name, addresses))
				.map(|(name, _, id)| (name.to_string(), id))
				.collect(),
			caller: Box::new(principal.clone()),
		}
	}
}

fn now_epoch() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

#[cfg(test)]
mod tests;

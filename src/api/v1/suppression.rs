//! `GET`, `POST /api/v1/suppression` and `DELETE /api/v1/suppression/{address}`.
//!
//! Lists, adds or clears suppressed recipient addresses. With `?account=`, the
//! operation targets an account name or sending address's per-account list;
//! without it, the global list.

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};

use crate::api::Principal;
use crate::api::audit::{SuppressionEvent, log_suppression_change};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};

use super::scope::{require_manage_unless_bound, require_unconfined};
use crate::api::api_keys::Scope;
use crate::queue::{Suppressed as Entry, SuppressionList};
use crate::suppression::AddError;

/// Hard ceiling on page size: list endpoints are never unbounded.
const MAX_LIMIT: usize = 100;

#[derive(Deserialize)]
pub struct ListParams {
	/// Restrict to a sending account's per-account list.
	account: Option<String>,
	/// Restrict to a tenant's list, by its name. Needs an unconfined key.
	tenant: Option<String>,
	limit: Option<usize>,
	/// Keyset cursor: return addresses strictly after this one.
	after: Option<String>,
}

#[derive(Serialize)]
pub struct SuppressionPage {
	addresses: Vec<String>,
	/// The same addresses, in the same order, with what each entry says.
	entries: Vec<SuppressionEntry>,
	/// Pass as `after` to fetch the next page; absent on the last page.
	#[serde(skip_serializing_if = "Option::is_none")]
	next_cursor: Option<String>,
}

#[derive(Serialize)]
pub struct SuppressionEntry {
	address: String,
	/// `account`, `tenant` or `server`.
	scope: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	since: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	reason: Option<String>,
	/// Absent for an entry that does not expire.
	#[serde(skip_serializing_if = "Option::is_none")]
	until: Option<String>,
}

fn row(entry: &Entry, scope: &'static str) -> SuppressionEntry {
	SuppressionEntry {
		address: entry.address.clone(),
		scope,
		since: entry.since.map(crate::clock::rfc3339),
		reason: entry.reason.clone(),
		until: entry.until.map(crate::clock::rfc3339),
	}
}

fn open(state: &ApiState) -> Result<SuppressionList, ApiError> {
	SuppressionList::open(state.data_dir()).map_err(|_| ApiError::internal())
}

struct AccountScope {
	/// The account the request named, by its name.
	name: String,
	keys: Vec<String>,
}

fn account_scope(
	state: &ApiState,
	principal: &Principal,
	requested: &str,
) -> Result<AccountScope, ApiError> {
	let requested = crate::directory_store::account_name(requested);
	let requested_address = crate::util::address::normalize(&requested);
	let views = state.store().account_views();
	let by_name = views
		.iter()
		.find(|(name, _, _)| name == &requested)
		.map(|(name, addresses, _)| (name.clone(), addresses.clone()));
	let by_address = views
		.iter()
		.find(|(_, addresses, _)| {
			addresses
				.iter()
				.any(|address| crate::util::address::normalize(address) == requested_address)
		})
		.map(|(name, addresses, _)| (name.clone(), addresses.clone()));
	let (name, addresses, by_name) = match (by_name, by_address) {
		(Some(account), _) => (account.0, account.1, true),
		(None, Some(account)) => (account.0, account.1, false),
		(None, None) => return Err(ApiError::not_found("no such account")),
	};
	if !principal.admits_account(&name, &addresses) {
		return Err(ApiError::not_found("no such account"));
	}
	let mut keys = if by_name {
		let mut keys = vec![name.clone()];
		keys.extend(addresses);
		keys
	} else {
		vec![requested_address]
	};
	keys.sort();
	keys.dedup();
	Ok(AccountScope { name, keys })
}

/// The list a request changed, as its audit line names it.
fn list_of(scope: Option<&AccountScope>, tenant: Option<&str>) -> String {
	match (scope, tenant) {
		(Some(scope), _) => format!("account:{}", crate::log_id::account(&scope.name)),
		(None, Some(tenant)) => format!("tenant:{tenant}"),
		(None, None) => "server".to_string(),
	}
}

/// One entry per address across the account's keys: the one that blocks
/// longest.
fn account_entries(suppression: &SuppressionList, scope: &AccountScope) -> Vec<Entry> {
	let mut entries = scope
		.keys
		.iter()
		.flat_map(|account| suppression.entries_for(account))
		.collect::<Vec<_>>();
	let end = |entry: &Entry| entry.until.unwrap_or(u64::MAX);
	entries.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| end(b).cmp(&end(a))));
	entries.dedup_by(|next, kept| next.address == kept.address);
	entries
}

/// List suppressed addresses (global, or per-account with `?account=`).
pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Query(params): Query<ListParams>,
) -> Result<Json<SuppressionPage>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_manage_unless_bound(&principal, Scope::ManageRead, "Listing suppressions")?;
	if params.tenant.is_some() && params.account.is_some() {
		return Err(ApiError::invalid_input("give account or tenant, not both"));
	}
	let scope = match &params.account {
		Some(account) => Some(account_scope(&state, &principal, account)?),
		None => {
			let what = if params.tenant.is_some() {
				"A tenant's suppression list"
			} else {
				"The global suppression list"
			};
			require_unconfined(&principal, what)?;
			None
		}
	};
	let limit = params.limit.unwrap_or(50).min(MAX_LIMIT);
	if limit == 0 {
		return Err(ApiError::field_out_of_range(
			"limit",
			"limit must be at least 1",
		));
	}
	let suppression = open(&state)?;
	let (all, scope_name) = match (&scope, &params.tenant) {
		(Some(scope), _) => (account_entries(&suppression, scope), "account"),
		(None, Some(tenant)) => (suppression.entries_for_tenant(tenant), "tenant"),
		(None, None) => (suppression.entries(), "server"),
	};
	let start = match &params.after {
		Some(cursor) => all.partition_point(|entry| &entry.address <= cursor),
		None => 0,
	};
	let entries: Vec<SuppressionEntry> = all
		.iter()
		.skip(start)
		.take(limit)
		.map(|entry| row(entry, scope_name))
		.collect();
	let addresses: Vec<String> = entries.iter().map(|entry| entry.address.clone()).collect();
	let next_cursor = if start + entries.len() < all.len() {
		addresses.last().cloned()
	} else {
		None
	};
	Ok(Json(SuppressionPage {
		addresses,
		entries,
		next_cursor,
	}))
}

#[derive(Deserialize)]
pub struct AddRequest {
	address: String,
	reason: Option<String>,
}

#[derive(Serialize)]
pub struct Suppressed {
	suppressed: String,
}

#[derive(Deserialize)]
pub struct AccountParams {
	account: Option<String>,
}

/// Add an address to the global list, or an account's with `?account=`.
pub async fn add(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Query(params): Query<AccountParams>,
	Json(request): Json<AddRequest>,
) -> Result<Json<Suppressed>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_manage_unless_bound(&principal, Scope::ManageWrite, "Suppressing an address")?;
	let scope = match &params.account {
		Some(account) => Some(account_scope(&state, &principal, account)?),
		None => {
			require_unconfined(&principal, "The global suppression list")?;
			None
		}
	};
	let suppression = open(&state)?;
	let account_keys: &[String] = scope
		.as_ref()
		.map_or(&[][..], |scope| scope.keys.as_slice());
	let added = crate::suppression::add(
		&suppression,
		&request.address,
		account_keys,
		request.reason.as_deref(),
		crate::suppression::API_DEFAULT_REASON,
	)
	.map_err(|error| match error {
		AddError::InvalidAddress(why) => {
			ApiError::value_not_allowed("address", &format!("invalid address: {why}"))
		}
		AddError::InvalidReason(problem) => ApiError::value_not_allowed("reason", &problem),
		AddError::Storage(_) => ApiError::internal(),
	})?;
	log_suppression_change(
		SuppressionEvent::Added,
		&added.address,
		&list_of(scope.as_ref(), None),
		principal.key_label(),
		client_ip.0,
	);
	Ok(Json(Suppressed {
		suppressed: added.address,
	}))
}

#[derive(Serialize)]
pub struct Removed {
	removed: String,
}

#[derive(Deserialize)]
pub struct RemoveParams {
	account: Option<String>,
	/// A tenant's list, by its name. Needs an unconfined key.
	tenant: Option<String>,
}

/// Remove an address from the global list, an account's with `?account=`, or a
/// tenant's with `?tenant=`.
pub async fn remove(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(address): Path<String>,
	Query(params): Query<RemoveParams>,
) -> Result<Json<Removed>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_manage_unless_bound(&principal, Scope::ManageWrite, "Lifting a suppression")?;
	if params.tenant.is_some() && params.account.is_some() {
		return Err(ApiError::invalid_input("give account or tenant, not both"));
	}
	let scope = match &params.account {
		Some(account) => Some(account_scope(&state, &principal, account)?),
		None => {
			let what = if params.tenant.is_some() {
				"A tenant's suppression list"
			} else {
				"The global suppression list"
			};
			require_unconfined(&principal, what)?;
			None
		}
	};
	let suppression = open(&state)?;
	let list = list_of(scope.as_ref(), params.tenant.as_deref());
	// The line is written only when the address was on a list the request
	// names, so a request for an address on none of them writes none.
	let removed = if let Some(tenant) = &params.tenant {
		suppression
			.remove_for_tenant(tenant, &address)
			.map_err(|_| ApiError::internal())?
	} else {
		match scope {
			Some(scope) => {
				let mut removed = false;
				for account in scope.keys {
					removed |= suppression
						.remove_for(&account, &address)
						.map_err(|_| ApiError::internal())?;
				}
				removed
			}
			None => suppression
				.remove(&address)
				.map_err(|_| ApiError::internal())?,
		}
	};
	if removed {
		log_suppression_change(
			SuppressionEvent::Removed,
			&address,
			&list,
			principal.key_label(),
			client_ip.0,
		);
	}
	Ok(Json(Removed { removed: address }))
}

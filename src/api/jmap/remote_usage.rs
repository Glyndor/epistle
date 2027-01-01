//! Which accounts need the ledger of a remote blob backend, and keeping it.
//!
//! Only an account with a storage limit, its own or one of a tenant, is ever
//! listed: with no limit nothing reads the ledger, and one left from a limit
//! that was lifted is removed.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{ApiState, MethodCall, Request};
use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::storage::BlobAccount;
use crate::storage::blob_usage::{FIRST_LISTING_WAIT, correct, forget, is_listed, listed_within};

/// How long a listing serves before an account is listed again.
const LISTING_AGE: Duration = Duration::from_secs(24 * 3600);

/// The partition of `name`, with the identifier the account holds.
pub(super) fn partition(state: &ApiState, name: &str) -> Option<BlobAccount> {
	BlobAccount::new_with_id(name, state.store().account_id(name))
}

/// Whether `account` counts against a storage limit, its own or one of a
/// tenant.
pub(super) fn is_limited(state: &ApiState, account: &str, addresses: &[String]) -> bool {
	state.quota_for_account(account).is_some()
		|| !state
			.tenant_limits()
			.storage_members(state.store(), addresses)
			.is_empty()
}

/// The accounts whose usage a check of `account` needs: the accounts that share
/// a tenant storage cap with it, and `account` itself when it has a quota of its
/// own.
fn checked_names(state: &ApiState, account: &str, addresses: &[String]) -> Vec<String> {
	let mut names = state
		.tenant_limits()
		.storage_members(state.store(), addresses);
	if state.quota_for_account(account).is_some() && !names.iter().any(|name| name == account) {
		names.push(account.to_string());
	}
	names
}

/// Whether the usage `account` is checked against is known: always with the
/// local backend, else once a listing has set the ledger of every account in
/// [`checked_names`]. An account with no limit checks nothing.
pub(super) fn usage_is_known(state: &ApiState, account: &str, addresses: &[String]) -> bool {
	!state.blob_backend().keeps_remotely()
		|| checked_names(state, account, addresses).iter().all(|name| {
			partition(state, name).is_none_or(|partition| is_listed(state.data_dir(), &partition))
		})
}

/// Before a request is dispatched, wait a bounded time for the first listing
/// of each account with a quota that it creates messages in: dispatch is
/// synchronous and refuses a create while [`usage_is_known`] says no.
pub(super) async fn await_listings(state: &ApiState, principal: &Principal, request: &Request) {
	let backend = state.blob_backend();
	if !backend.keeps_remotely()
		|| state
			.require_scope_for_principal(principal, Scope::MailWrite)
			.is_err()
	{
		return;
	}
	let until = tokio::time::Instant::now() + FIRST_LISTING_WAIT;
	for MethodCall(name, args, _) in &request.method_calls {
		if !matches!(name.as_str(), "Email/set" | "Email/copy") || args.get("create").is_none() {
			continue;
		}
		let Some(account) = args
			.get("accountId")
			.and_then(Value::as_str)
			.and_then(|raw| state.store().resolve_wire_id(raw))
		else {
			continue;
		};
		let Some(view) = state.accounts().into_iter().find(|view| {
			view.name == account && principal.admits_account(&view.name, &view.addresses)
		}) else {
			continue;
		};
		for name in checked_names(state, &view.name, &view.addresses) {
			if let Some(partition) = partition(state, &name) {
				let left = until.saturating_duration_since(tokio::time::Instant::now());
				listed_within(Arc::clone(backend), state.data_dir(), partition, left).await;
			}
		}
	}
}

/// Whether what every upload of `account` is checked against is known: its
/// own usage and that of the accounts sharing a tenant cap with it. Waits a
/// bounded time for the listings that have not ended. Always true with the
/// local backend, and for an account with no limit.
pub(super) async fn ready_for_upload(
	state: &ApiState,
	account: &str,
	addresses: &[String],
) -> bool {
	let backend = state.blob_backend();
	if !backend.keeps_remotely() {
		return true;
	}
	let until = tokio::time::Instant::now() + FIRST_LISTING_WAIT;
	let mut ready = true;
	for name in checked_names(state, account, addresses) {
		let Some(partition) = partition(state, &name) else {
			continue;
		};
		let left = until.saturating_duration_since(tokio::time::Instant::now());
		ready &= listed_within(Arc::clone(backend), state.data_dir(), partition, left).await;
	}
	ready
}

/// One pass over the accounts with a limit: list those not listed within
/// [`LISTING_AGE`], deleting their blobs older than `ttl`. `listed` keeps
/// when each account was last listed, from one pass to the next.
pub(crate) async fn upkeep(state: &ApiState, ttl: Duration, listed: &mut HashMap<String, Instant>) {
	for view in state.accounts() {
		if !is_limited(state, &view.name, &view.addresses) {
			listed.remove(&view.name);
			if let Some(partition) = partition(state, &view.name) {
				let data_dir = state.data_dir().to_path_buf();
				let gone = tokio::task::spawn_blocking(move || forget(&data_dir, &partition));
				if let Err(error) = gone.await {
					tracing::warn!(%error, "cannot remove a usage ledger");
				}
			}
			continue;
		}
		let fresh = listed
			.get(&view.name)
			.is_some_and(|at| at.elapsed() < LISTING_AGE);
		if fresh {
			continue;
		}
		let Some(partition) = partition(state, &view.name) else {
			continue;
		};
		let backend = state.blob_backend().as_ref();
		match correct(backend, state.data_dir(), &partition, Some(ttl)).await {
			Ok(removed) => {
				if removed > 0 {
					tracing::info!(removed, "reclaimed expired JMAP blobs from the store");
				}
				listed.insert(view.name, Instant::now());
			}
			Err(error) => tracing::warn!(
				account = %crate::log_id::account(&view.name),
				%error,
				"cannot list the blobs of the account"
			),
		}
	}
}

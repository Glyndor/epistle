//! Removing an account on a task of its own.
//!
//! [`crate::directory_store::removal::remove_account_on`] clears the
//! account's footprint in steps, and some of them wait: the ban rows and the
//! Bayesian corpus live in a database. A client that goes away drops its
//! handler at one of those waits, and the removal would stop there with the
//! satellites already gone, the account and its keys still present and no
//! audit line. The removal, the forgetting of the account's push
//! subscriptions and the line that records it run on a task that the request
//! does not own, as the ban routes do for their changes
//! (`v1::bans::detached`): the request only waits for its end.
//!
//! The task can also end without finishing: the runtime that runs it goes
//! down, the task is aborted, or a step panics. The footprint of the account
//! may then be half cleared, so the task holds a guard that writes the line of
//! a removal that stopped half way when it is dropped.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use crate::api::audit::{self, AuditEvent, Carried};
use crate::api::state::ApiState;
use crate::directory_store::removal::{QueuePolicy, Removed, remove_account_on};
use crate::directory_store::{DynamicAccount, StoreError};

/// Which route removes the account: SCIM writes a second line of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
	Rest,
	Scim,
}

/// Writes `account.removal_incomplete` when it is dropped with the removal
/// under way and not finished: after an error, and also when the task is
/// cancelled or panics.
struct Incomplete {
	/// The addresses of the account, once the removal got past the refusals
	/// and began to clear its footprint.
	under_way: Arc<OnceLock<Vec<String>>>,
	/// Whether the removal reached its end and was recorded.
	finished: bool,
	/// The subscriber and the span of the request that started the removal,
	/// so the line is written on whichever thread drops the guard.
	carried: Carried,
	/// The account the removal was about.
	name: String,
	/// The address the request came from.
	client_ip: Option<IpAddr>,
}

impl Drop for Incomplete {
	fn drop(&mut self) {
		if let Some(addresses) = self.under_way.get()
			&& !self.finished
		{
			self.carried.run(|| {
				audit::log_account_removal_incomplete(&self.name, self.client_ip, addresses)
			});
		}
	}
}

/// Remove `name`, record it, and answer with the counts. The work and its
/// audit line finish whatever happens to the caller's future.
///
/// `authorize` is the caller's own check of the account. The store asks it
/// again under the account's lock, at the write that reserves the account,
/// before anything of it is destroyed.
pub(crate) async fn remove(
	state: &ApiState,
	name: &str,
	queue: QueuePolicy,
	via: Via,
	client_ip: Option<IpAddr>,
	authorize: impl FnOnce(&DynamicAccount) -> bool + Send + 'static,
) -> Result<Removed, StoreError> {
	spawn_removal(state, name, queue, via, client_ip, authorize)
		.await
		.unwrap_or_else(|_| {
			Err(StoreError::Io(std::io::Error::other(
				"the removal task ended before it finished",
			)))
		})
}

/// Start the removal on a task of its own and hand back its handle.
pub(crate) fn spawn_removal(
	state: &ApiState,
	name: &str,
	queue: QueuePolicy,
	via: Via,
	client_ip: Option<IpAddr>,
	authorize: impl FnOnce(&DynamicAccount) -> bool + Send + 'static,
) -> tokio::task::JoinHandle<Result<Removed, StoreError>> {
	let state = state.clone();
	let name = name.to_string();
	let carried = Carried::capture();
	// Whether the removal got past the refusals. The store asks `authorize`
	// about the account under its lock, right before it reserves it, so an
	// error after that answer may have left the footprint half cleared; an
	// error before it left everything as it was. The addresses are taken at
	// that answer, while the account still has them.
	let under_way = Arc::new(OnceLock::new());
	let mark = Arc::clone(&under_way);
	let guard = Incomplete {
		under_way,
		finished: false,
		carried,
		name: name.clone(),
		client_ip,
	};
	tokio::spawn(async move {
		// The task owns the guard, so it is dropped when the task ends,
		// however it ends.
		let mut guard = guard;
		let removed = remove_account_on(
			state.store(),
			state.spool(),
			state.data_dir(),
			&name,
			queue,
			state.bayes_store(),
			state.blob_backend().as_ref(),
			move |account: &DynamicAccount| {
				let allowed = authorize(account);
				if allowed {
					let _ = mark.set(account.addresses.clone());
				}
				allowed
			},
		)
		.await;
		if let Ok(counts) = &removed {
			crate::api::jmap::push_subscription::forget_account(&state, &name);
			guard.carried.run(|| {
				if via == Via::Scim {
					audit::log_privilege_change(AuditEvent::AccountRemoved, &name, client_ip);
				}
				let addresses = guard.under_way.get().map_or(&[][..], Vec::as_slice);
				audit::log_account_removal(&name, client_ip, counts, addresses);
			});
			guard.finished = true;
		}
		removed
	})
}

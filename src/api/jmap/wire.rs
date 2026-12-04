//! The `accountId` of JMAP is the identifier of the account, not its name.
//!
//! The Session, the method responses, the blob URLs and the `StateChange`
//! push name an account by its `AccountId` (see `directory_store::wire_id`),
//! or by its name while it holds none. What comes in may carry either, so a
//! client that stored the name keeps working; every handler below this layer
//! sees the name.

use serde_json::Value;

use super::super::Principal;
use super::ApiState;
use crate::directory_store::{HeldAccounts, WireTarget};

/// The arguments and response fields that name an account.
const KEYS: [&str; 2] = ["accountId", "fromAccountId"];

/// The accounts a call named, as the client named them. What a client asked
/// by identifier stays here, out of the arguments the handlers read: they see
/// names only, and [`hold`] checks the identifier against the account that
/// holds the name when the call runs.
pub(super) struct Targets {
	account: Option<WireTarget>,
	from: Option<WireTarget>,
}

/// The accounts held still for a call, when it named one by identifier: until
/// this drops no account is removed, replaced or changed, in this process or
/// another.
pub(super) struct Held<'a>(Option<HeldAccounts<'a>>);

impl<'a> Held<'a> {
	/// The hold of a call that named no account by identifier.
	pub(super) fn none() -> Self {
		Self(None)
	}

	/// The accounts held, when the call took the hold.
	pub(super) fn accounts(&self) -> Option<&HeldAccounts<'a>> {
		self.0.as_ref()
	}
}

/// Replace the identifiers `args` names with the names of their accounts.
/// `None` when the `accountId` is an identifier no account holds: the method
/// is answered `accountNotFound`, as for a name no account has. An unknown
/// `fromAccountId` is left for the method, which answers it in its own terms.
pub(super) fn accept(state: &ApiState, args: &mut Value) -> Option<Targets> {
	let mut targets = Targets {
		account: None,
		from: None,
	};
	let Some(map) = args.as_object_mut() else {
		return Some(targets);
	};
	for key in KEYS {
		let Some(raw) = map.get(key).and_then(Value::as_str) else {
			continue;
		};
		match state.store().resolve_wire(raw) {
			Ok(target) => {
				map.insert(key.to_string(), Value::String(target.name().to_string()));
				if key == "accountId" {
					targets.account = Some(target);
				} else {
					targets.from = Some(target);
				}
			}
			Err(_) if key == "accountId" => return None,
			Err(_) => {}
		}
	}
	Some(targets)
}

/// Whether a method writes or deletes: `/set`, `/copy` and `/import` (RFC 8620
/// sections 5.3 to 5.4, RFC 8621 section 4.8). Only these keep the accounts
/// held while they run.
pub(super) fn writes(method: &str) -> bool {
	["/set", "/copy", "/import"]
		.iter()
		.any(|suffix| method.ends_with(suffix))
}

/// Hold the accounts still when `targets` names one by identifier, and check
/// under the hold that the account of that name still holds the identifier,
/// is not being removed, and is within reach of `principal`. The hold lasts
/// until the call is answered, so the account cannot be replaced by another
/// of the same name between this check and the operation. The error is the
/// type of the method error to answer: a call by name takes no hold and
/// keeps its behaviour. Only a method that [`writes`] keeps the hold; the
/// others use [`check`].
pub(super) fn hold<'a>(
	state: &'a ApiState,
	principal: &Principal,
	targets: &Targets,
) -> Result<Held<'a>, &'static str> {
	#[cfg(test)]
	run_hook();
	let by_id = [&targets.account, &targets.from]
		.into_iter()
		.flatten()
		.any(|target| target.id().is_some());
	if !by_id {
		return Ok(Held::none());
	}
	let held = crate::util::blocking::may_block(|| state.store().hold_accounts())
		.map_err(|_| "serverFail")?;
	let asked = [
		(&targets.account, "accountNotFound"),
		(&targets.from, "fromAccountNotFound"),
	];
	for (target, refusal) in asked {
		let Some(target) = target else {
			continue;
		};
		let Some(id) = target.id() else {
			continue;
		};
		let name = target.name();
		let current = held.id_of(name) == Some(id) && !held.removal_pending(name);
		let admitted = held
			.addresses_of(name)
			.is_some_and(|addresses| principal.admits_account(name, &addresses));
		if !(current && admitted) {
			return Err(refusal);
		}
	}
	Ok(Held(Some(held)))
}

/// The same check as [`hold`], for a method that only reads: the accounts are
/// held for the check and released before the method runs, so a read does not
/// serialise the requests behind it, nor delay `account add` or `remove`. A
/// read that finds the account replaced a moment later has destroyed nothing.
pub(super) fn check(
	state: &ApiState,
	principal: &Principal,
	targets: &Targets,
) -> Result<(), &'static str> {
	drop(hold(state, principal, targets)?);
	#[cfg(test)]
	run_after_check_hook();
	Ok(())
}

#[cfg(test)]
thread_local! {
	static BEFORE_HOLD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
		const { std::cell::RefCell::new(None) };
	static AFTER_CHECK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
		const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, after a call's identifiers are resolved
/// and before the accounts are held: what a test does there is what another
/// process does between the two.
#[cfg(test)]
pub(crate) fn before_hold_for_tests(hook: impl FnOnce() + 'static) {
	BEFORE_HOLD.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

/// Run `hook` once, on this thread, after [`check`] released the accounts and
/// before the method runs: a test there sees whether the read still holds them.
#[cfg(test)]
pub(crate) fn after_check_for_tests(hook: impl FnOnce() + 'static) {
	AFTER_CHECK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_after_check_hook() {
	if let Some(hook) = AFTER_CHECK.with(|slot| slot.borrow_mut().take()) {
		hook();
	}
}

#[cfg(test)]
fn run_hook() {
	if let Some(hook) = BEFORE_HOLD.with(|slot| slot.borrow_mut().take()) {
		hook();
	}
}

/// Replace the account names a method response carries, `[name, arguments,
/// callId]`, with what a client is shown.
pub(super) fn announce(state: &ApiState, response: &mut Value) {
	let Some(body) = response.get_mut(1).and_then(Value::as_object_mut) else {
		return;
	};
	for key in KEYS {
		let Some(name) = body.get(key).and_then(Value::as_str) else {
			continue;
		};
		let shown = state.store().account_wire_id(name);
		body.insert(key.to_string(), Value::String(shown));
	}
}

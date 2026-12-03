//! The `accountId` of JMAP is the identifier of the account, not its name.
//!
//! The Session, the method responses, the blob URLs and the `StateChange`
//! push name an account by its `AccountId` (see `directory_store::wire_id`),
//! or by its name while it holds none. What comes in may carry either, so a
//! client that stored the name keeps working; every handler below this layer
//! sees the name.

use serde_json::Value;

use super::ApiState;

/// The arguments and response fields that name an account.
const KEYS: [&str; 2] = ["accountId", "fromAccountId"];

/// Replace the identifiers `args` names with the names of their accounts.
/// `false` when the `accountId` is an identifier no account holds: the method
/// is answered `accountNotFound`, as for a name no account has. An unknown
/// `fromAccountId` is left for the method, which answers it in its own terms.
pub(super) fn accept(state: &ApiState, args: &mut Value) -> bool {
	let Some(map) = args.as_object_mut() else {
		return true;
	};
	for key in KEYS {
		let Some(raw) = map.get(key).and_then(Value::as_str) else {
			continue;
		};
		match state.store().resolve_wire_id(raw) {
			Some(name) => {
				map.insert(key.to_string(), Value::String(name));
			}
			None if key == "accountId" => return false,
			None => {}
		}
	}
	true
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

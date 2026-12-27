//! `Email/copy` (RFC 8620 section 5.4): copy messages from an accessible source
//! account into the destination account, leaving the source intact. A call that
//! asks for it also destroys the originals of the copies it made.

use serde_json::{Map, Value, json};

use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::jmap::objects;
use crate::api::jmap::remote_usage;
use crate::api::jmap::state;
use crate::api::state::ApiState;
use crate::imap::mailbox::Filing;
use crate::imap::threads::Wait;

use super::{append_within_quota, destroy_email};

/// `Email/copy` (RFC 8620 section 5.4). Each state the call names is checked
/// before anything is copied or destroyed: `ifFromInState` against the state of
/// the source, `ifInState` against the state of the destination, and
/// `destroyFromIfInState` against the state of the source, when the originals
/// are destroyed. The call holds the turn of both accounts (see `set_lock`).
pub(in crate::api::jmap) fn email_copy(
	state: &ApiState,
	principal: &Principal,
	args: &Value,
	call_id: &str,
) -> Value {
	let Some(account) = args.get("accountId").and_then(Value::as_str) else {
		return json!(["error", { "type": "invalidArguments" }, call_id]);
	};
	let accounts = state.accounts();
	let Some(destination) = accounts.iter().find(|a| a.name == account) else {
		return json!(["error", { "type": "accountNotFound" }, call_id]);
	};
	if !principal.admits_account(&destination.name, &destination.addresses) {
		return json!(["error", { "type": "accountNotFound" }, call_id]);
	}
	let Some(source) = args.get("fromAccountId").and_then(Value::as_str) else {
		return json!(["error", { "type": "invalidArguments" }, call_id]);
	};
	let source_view = accounts.iter().find(|a| a.name == source);
	let source_allowed =
		source_view.is_some_and(|view| principal.admits_account(&view.name, &view.addresses));
	if !source_allowed
		|| state
			.require_scope_for_principal(principal, Scope::MailRead)
			.is_err()
	{
		return json!(["error", { "type": "fromAccountNotFound" }, call_id]);
	}
	let destroy_originals = match args.get("onSuccessDestroyOriginal") {
		None | Some(Value::Null) => false,
		Some(Value::Bool(flag)) => *flag,
		Some(_) => return json!(["error", { "type": "invalidArguments" }, call_id]),
	};
	let expected_from = match state::state_argument(args, "ifFromInState", call_id) {
		Ok(expected) => expected,
		Err(error) => return error,
	};
	let expected_in = match state::state_argument(args, "ifInState", call_id) {
		Ok(expected) => expected,
		Err(error) => return error,
	};
	let expected_destroy = if destroy_originals {
		match state::state_argument(args, "destroyFromIfInState", call_id) {
			Ok(expected) => expected,
			Err(error) => return error,
		}
	} else {
		None
	};
	let from_state = email_state(state, source);
	let old_state = email_state(state, account);
	if expected_from.is_some_and(|expected| expected != from_state)
		|| expected_in.is_some_and(|expected| expected != old_state)
		|| expected_destroy.is_some_and(|expected| expected != from_state)
	{
		return json!(["error", { "type": "stateMismatch" }, call_id]);
	}
	let mut created = Map::new();
	let mut not_created = Map::new();
	// The source id of each copy that was made, once per id.
	let mut originals: Vec<String> = Vec::new();
	// One wait for the thread lock, however many emails the call makes.
	let wait = Wait::default();
	if let Some(create) = args.get("create").and_then(Value::as_object) {
		// A quota that cannot be checked yet admits nothing (see `remote_usage`).
		let known = remote_usage::usage_is_known(state, account, &destination.addresses);
		for (cid, spec) in create {
			if !known {
				not_created.insert(cid.clone(), json!({ "type": "serverUnavailable" }));
				continue;
			}
			match copy_email(
				state.data_dir(),
				source,
				account,
				spec,
				state.crypto(),
				state.quota_for_account(account),
				&wait,
			) {
				Ok(info) => {
					if let Some(id) = spec.get("id").and_then(Value::as_str)
						&& !originals.iter().any(|known| known == id)
					{
						originals.push(id.to_string());
					}
					created.insert(cid.clone(), info);
				}
				Err(reason) => {
					not_created.insert(cid.clone(), json!({ "type": reason }));
				}
			}
		}
	}
	let mut destroyed = Vec::new();
	let mut not_destroyed = Map::new();
	if destroy_originals {
		for id in originals {
			match destroy_email(
				state.data_dir(),
				source,
				&id,
				state.crypto(),
				state.deleted_retention_days(),
			) {
				Ok(()) => destroyed.push(json!(id)),
				Err(reason) => {
					not_destroyed.insert(id, json!({ "type": reason }));
				}
			}
		}
	}
	let new_state = email_state(state, account);
	let mut answer = json!({
		"fromAccountId": source, "accountId": account,
		"oldState": old_state, "newState": new_state,
		"created": created, "notCreated": not_created,
	});
	if let Some(fields) = answer.as_object_mut().filter(|_| destroy_originals) {
		fields.insert("destroyed".to_string(), json!(destroyed));
		fields.insert("notDestroyed".to_string(), Value::Object(not_destroyed));
	}
	json!(["Email/copy", answer, call_id])
}

/// The state of `Email` in `account`: `"0"` for an account with no journal yet.
fn email_state(state: &ApiState, account: &str) -> String {
	state::email_get_state(state.data_dir(), account).unwrap_or_else(|| "0".to_string())
}

/// Copy one message (by `id`) into the target account, keeping the source.
pub(super) fn copy_email(
	data_dir: &std::path::Path,
	source: &str,
	account: &str,
	spec: &Value,
	crypto: &crate::storage::MessageCrypto,
	quota: Option<u64>,
	wait: &Wait,
) -> Result<Value, &'static str> {
	let id = spec.get("id").and_then(Value::as_str).ok_or("notFound")?;
	let target = spec
		.get("mailboxIds")
		.and_then(Value::as_object)
		.and_then(|m| m.iter().find(|(_, v)| v.as_bool() == Some(true)))
		.map(|(name, _)| name.clone())
		.unwrap_or_else(|| "INBOX".to_string());
	let raw = objects::find_email_raw(data_dir, source, id, crypto)
		.ok_or_else(|| super::unread(data_dir, source, id))?;
	// A copy inside the account stays in the thread of its source.
	let filing = Filing::Required {
		source: (source == account)
			.then(|| uuid::Uuid::parse_str(id).ok())
			.flatten(),
		wait,
	};
	let (new_id, thread) =
		append_within_quota(data_dir, account, &target, &[], filing, &raw, crypto, quota)?;
	let thread = thread.ok_or("serverFail")?;
	Ok(json!({
		"id": new_id.to_string(),
		"blobId": new_id.to_string(),
		"threadId": thread.to_string(),
		"size": raw.len(),
	}))
}

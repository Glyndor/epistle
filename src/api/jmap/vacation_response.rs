//! `VacationResponse` JMAP object (RFC 8621 §8): the account's vacation
//! autoresponse setting. Stored at `<account>/.vacation.json`; `/get` reads
//! it, `/set` validates and rewrites it.
//!
//! The object is a singleton: only the id `singleton` is valid (RFC 8621
//! §8.2: "There MUST be exactly one VacationResponse object ... the id is
//! `singleton`"). `/set` therefore refuses `create` and `destroy` with
//! `forbidden` and only honours an `update` keyed by `singleton`. The
//! `state` string is a UUID v7 stored with the setting and minted by every
//! write, so any change is visible to the next `/get`; `ifInState` is
//! compared and the change written under one lock.

use serde_json::{Value, json};

use super::Principal;
use super::send_gate::SendGate;
use super::wire::Held;
use crate::api::audit::log_vacation_change;
use crate::api::state::ApiState;
use crate::directory_store::HeldAccounts;
use crate::storage::vacation_store::{
	self, EditResult, MAX_BODY_BYTES, VacationSetting, edit as edit_setting, read_versioned,
};
use crate::util::header::MAX_HEADER_VALUE_LEN;

/// The only id a `VacationResponse` ever has (RFC 8621 §8).
pub(crate) const SINGLETON_ID: &str = "singleton";

/// The full list of properties the JMAP object carries (RFC 8621 §8.1).
const PROPERTIES: [&str; 7] = [
	"id",
	"isEnabled",
	"fromDate",
	"toDate",
	"subject",
	"textBody",
	"htmlBody",
];

/// `VacationResponse/get` (RFC 8621 §8.2): read the singleton, returning the
/// stored fields. `accountId` is required, and a request naming an account
/// the principal does not have access to is refused with `accountNotFound`,
/// the same pattern every other per-account JMAP method uses. `ids` (null
/// for every object) and `properties` behave as for any `/get` (RFC 8620
/// section 5.1); `id` is always returned.
pub(crate) fn get(
	state: &ApiState,
	principal: &Principal,
	args: &Value,
	call_id: &str,
	outer: &Held<'_>,
) -> Value {
	let account = match super::state::admitted_account(state, principal, args, call_id) {
		Ok(account) => account,
		Err(error) => return error,
	};
	let Some(properties) = requested_properties(args) else {
		return method_error("invalidArguments", call_id);
	};
	let _held = match hold_account(state, &account, call_id, outer) {
		Ok(held) => held,
		Err(error) => return error,
	};
	let (wanted, not_found): (Vec<&str>, Vec<&str>) = match args.get("ids") {
		None | Some(Value::Null) => (vec![SINGLETON_ID], Vec::new()),
		Some(Value::Array(ids)) => {
			match ids.iter().map(Value::as_str).collect::<Option<Vec<_>>>() {
				Some(ids) => ids.into_iter().partition(|id| *id == SINGLETON_ID),
				None => return method_error("invalidArguments", call_id),
			}
		}
		Some(_) => return method_error("invalidArguments", call_id),
	};
	let versioned = match read_versioned(state.data_dir(), &account) {
		Ok(versioned) => versioned,
		Err(error) => return store_failure(&error, &account, call_id),
	};
	let list: Vec<Value> = if wanted.is_empty() {
		Vec::new()
	} else {
		vec![project(&versioned.setting, &properties)]
	};
	json!([
		"VacationResponse/get",
		{
			"accountId": account,
			"state": versioned.state.to_string(),
			"list": list,
			"notFound": not_found,
		},
		call_id,
	])
}

/// `VacationResponse/set` (RFC 8621 §8.2): update the singleton. `create`
/// and `destroy` are refused with `forbidden`; an update of `singleton` is
/// validated and persisted. Validation: dates are UTCDate, `fromDate` is
/// not after `toDate`, both bodies stay under [`MAX_BODY_BYTES`], and the
/// subject fits one header line with no control characters. The
/// reverse-path the server emits, and its `Auto-Submitted: auto-replied`
/// marker, are server concerns, not user input. The `Write` scope is
/// checked by the dispatcher before this runs.
pub(crate) fn set(
	state: &ApiState,
	principal: &Principal,
	args: &Value,
	call_id: &str,
	outer: &Held<'_>,
) -> Value {
	let account = match super::state::admitted_account(state, principal, args, call_id) {
		Ok(account) => account,
		Err(error) => return error,
	};
	let _held = match hold_account(state, &account, call_id, outer) {
		Ok(held) => held,
		Err(error) => return error,
	};
	let expected = match super::state::if_in_state(args, call_id) {
		Ok(expected) => expected,
		Err(error) => return error,
	};
	let mut not_created = serde_json::Map::new();
	let mut not_updated = serde_json::Map::new();
	let mut not_destroyed = serde_json::Map::new();
	if let Some(creates) = args.get("create").and_then(Value::as_object) {
		for key in creates.keys() {
			not_created.insert(key.clone(), forbidden_value());
		}
	}
	if let Some(destroys) = args.get("destroy").and_then(Value::as_array) {
		for id in destroys.iter().filter_map(Value::as_str) {
			not_destroyed.insert(id.to_string(), forbidden_value());
		}
	}
	let gate = SendGate::of(state, principal, &account);
	let mut updated = serde_json::Map::new();
	let updates = args.get("update").and_then(Value::as_object);
	for id in updates.into_iter().flat_map(|updates| updates.keys()) {
		if id != SINGLETON_ID {
			not_updated.insert(id.clone(), json!({ "type": "notFound" }));
		}
	}
	let (old_state, new_state) = match updates.and_then(|updates| updates.get(SINGLETON_ID)) {
		None => {
			let current = match read_versioned(state.data_dir(), &account) {
				Ok(versioned) => versioned.state.to_string(),
				Err(error) => return store_failure(&error, &account, call_id),
			};
			if expected.is_some_and(|expected| expected != current) {
				return method_error("stateMismatch", call_id);
			}
			(current.clone(), current)
		}
		Some(patch) => {
			// The state check, the validation and the write are one step under
			// the account's vacation lock: two requests carrying the same
			// `ifInState` cannot both be accepted.
			let outcome = edit_setting(state.data_dir(), &account, expected, |current| {
				let next = apply_patch(current, patch)?;
				// A reply that is on makes the server send mail: switching it
				// on, or changing one that is on, takes `send`, as storing a
				// script that replies does. Switching it off, or editing one
				// that stays off, takes only `write`.
				if next.is_enabled && next != *current && !gate.is_open() {
					return Err(json!({
						"type": "forbidden",
						"description": gate.describe("a vacation reply that is on"),
					}));
				}
				Ok(next)
			});
			match outcome {
				Ok((_, EditResult::Stale)) => return method_error("stateMismatch", call_id),
				Ok((old, EditResult::Rejected(error))) => {
					not_updated.insert(SINGLETON_ID.to_string(), error);
					(old.to_string(), old.to_string())
				}
				Ok((old, EditResult::Written(new))) => {
					updated.insert(SINGLETON_ID.to_string(), Value::Null);
					log_vacation_change(&account, principal.key_label(), principal.client_ip());
					(old.to_string(), new.to_string())
				}
				Err(error) => return store_failure(&error, &account, call_id),
			}
		}
	};
	json!([
		"VacationResponse/set",
		{
			"accountId": account,
			"oldState": old_state,
			"newState": new_state,
			"created": serde_json::Map::<String, Value>::new(),
			"notCreated": not_created,
			"updated": updated,
			"notUpdated": not_updated,
			"destroyed": Vec::<Value>::new(),
			"notDestroyed": not_destroyed,
		},
		call_id,
	])
}

/// The `properties` argument: every property when absent or null, `None`
/// when it is not a list of known names.
fn requested_properties(args: &Value) -> Option<Vec<&'static str>> {
	match args.get("properties") {
		None | Some(Value::Null) => Some(PROPERTIES.to_vec()),
		Some(Value::Array(names)) => names
			.iter()
			.map(|name| {
				let name = name.as_str()?;
				PROPERTIES.iter().copied().find(|known| *known == name)
			})
			.collect(),
		Some(_) => None,
	}
}

/// Map a stored [`VacationSetting`] to its JMAP object form, keeping `id`
/// and the requested `properties`. Absent properties (e.g. `textBody` left
/// unset) become `null`, the same as the RFC's example shape.
fn project(setting: &VacationSetting, properties: &[&str]) -> Value {
	let mut object = json!({
		"id": SINGLETON_ID,
		"isEnabled": setting.is_enabled,
		"fromDate": setting.from_date,
		"toDate": setting.to_date,
		"subject": setting.subject,
		"textBody": setting.text_body,
		"htmlBody": setting.html_body,
	});
	if let Some(fields) = object.as_object_mut() {
		fields.retain(|name, _| name == "id" || properties.contains(&name.as_str()));
	}
	object
}

/// A vacation setting that cannot be read or written, as a method error. The
/// cause stays in the log, without the account's name; the file is left as it
/// is and nothing is made up in its place.
fn store_failure(error: &std::io::Error, account: &str, call_id: &str) -> Value {
	tracing::warn!(
		error = %error,
		account = %crate::log_id::account(account),
		"the vacation setting could not be read or written"
	);
	method_error("serverFail", call_id)
}

/// Hold a dynamic account still while its setting is read or changed: until
/// the guard drops no removal can reserve it, so the directory the setting
/// lives in is not deleted, and recreated for a new account of the same name,
/// under the request. An account that is gone or being removed is
/// `accountNotFound`. A static account cannot be removed and needs no hold.
/// A call that named the account by identifier holds the accounts already
/// (`outer`): that hold is checked here and no second one is taken, which
/// would wait for the first. The lock of `accounts.toml` is taken before the
/// vacation lock.
fn hold_account<'a>(
	state: &'a ApiState,
	account: &str,
	call_id: &str,
	outer: &Held<'_>,
) -> Result<Option<HeldAccounts<'a>>, Value> {
	if let Some(held) = outer.accounts() {
		return still_there(held, account, call_id).map(|()| None);
	}
	let dynamic = state
		.accounts()
		.into_iter()
		.find(|view| view.name == account)
		.is_some_and(|view| view.dynamic);
	if !dynamic {
		return Ok(None);
	}
	let held =
		crate::util::blocking::may_block(|| state.store().hold_accounts()).map_err(|error| {
			store_failure(&std::io::Error::other(error.to_string()), account, call_id)
		})?;
	still_there(&held, account, call_id)?;
	Ok(Some(held))
}

/// `accountNotFound` unless `account` is in the held accounts and no removal
/// has reserved it.
fn still_there(held: &HeldAccounts<'_>, account: &str, call_id: &str) -> Result<(), Value> {
	if held.removal_pending(account) || held.addresses_of(account).is_none() {
		return Err(method_error("accountNotFound", call_id));
	}
	Ok(())
}

fn method_error(kind: &str, call_id: &str) -> Value {
	json!(["error", { "type": kind }, call_id])
}

fn forbidden_value() -> Value {
	json!({ "type": "forbidden" })
}

/// Validate and merge `patch` into `current`. The result is the new
/// setting to persist. Returning `Err(value)` produces the matching
/// `notUpdated` entry: an `invalidProperties` error with the offending
/// names, or `invalidPatch` when the body is not an object.
fn apply_patch(current: &VacationSetting, patch: &Value) -> Result<VacationSetting, Value> {
	let Some(patch) = patch.as_object() else {
		return Err(json!({ "type": "invalidPatch" }));
	};
	let unknown: Vec<&str> = patch
		.keys()
		.map(String::as_str)
		.filter(|name| !PROPERTIES.contains(name))
		.collect();
	if !unknown.is_empty() {
		return Err(json!({
			"type": "invalidProperties",
			"properties": unknown,
		}));
	}
	let mut bad: Vec<&str> = Vec::new();
	let mut next = current.clone();
	if let Some(value) = patch.get("id")
		&& value.as_str() != Some(SINGLETON_ID)
	{
		bad.push("id");
	}
	if let Some(value) = patch.get("isEnabled") {
		match value.as_bool() {
			Some(b) => next.is_enabled = b,
			None => bad.push("isEnabled"),
		}
	}
	if let Some(value) = patch.get("fromDate") {
		next.from_date = match parse_optional_date(value) {
			Ok(parsed) => parsed,
			Err(()) => {
				bad.push("fromDate");
				None
			}
		};
	}
	if let Some(value) = patch.get("toDate") {
		next.to_date = match parse_optional_date(value) {
			Ok(parsed) => parsed,
			Err(()) => {
				bad.push("toDate");
				None
			}
		};
	}
	if let Some(value) = patch.get("subject") {
		next.subject = match parse_optional_string(value) {
			Ok(parsed) if parsed.as_deref().is_none_or(header_safe) => parsed,
			_ => {
				bad.push("subject");
				None
			}
		};
	}
	if let Some(value) = patch.get("textBody") {
		next.text_body = match parse_optional_string(value) {
			Ok(parsed) => parsed,
			Err(()) => {
				bad.push("textBody");
				None
			}
		};
	}
	if let Some(value) = patch.get("htmlBody") {
		next.html_body = match parse_optional_string(value) {
			Ok(parsed) => parsed,
			Err(()) => {
				bad.push("htmlBody");
				None
			}
		};
	}
	// A body field over the per-server size cap is reported as
	// `invalidProperties` so the client can shorten the value.
	for (key, value) in [("textBody", &next.text_body), ("htmlBody", &next.html_body)] {
		if let Some(body) = value
			&& body.len() > MAX_BODY_BYTES
		{
			bad.push(key);
		}
	}
	if next.from_date.is_some() && next.to_date.is_some() {
		let from = vacation_store::utc_date_to_unix_secs(next.from_date.as_deref());
		let to = vacation_store::utc_date_to_unix_secs(next.to_date.as_deref());
		if let (Some(from), Some(to)) = (from, to)
			&& from > to
		{
			bad.push("fromDate");
			bad.push("toDate");
		}
	}
	if !bad.is_empty() {
		bad.sort_unstable();
		bad.dedup();
		return Err(json!({
			"type": "invalidProperties",
			"properties": bad,
		}));
	}
	Ok(next)
}

fn parse_optional_date(value: &Value) -> Result<Option<String>, ()> {
	if value.is_null() {
		return Ok(None);
	}
	let Some(text) = value.as_str() else {
		return Err(());
	};
	if vacation_store::utc_date_to_unix_secs(Some(text)).is_some() {
		Ok(Some(text.to_string()))
	} else {
		Err(())
	}
}

/// A subject becomes the reply's `Subject:` header: a line break would end
/// it and start a header of the client's choosing, so any control
/// character is refused, as is a value longer than one header line.
fn header_safe(subject: &str) -> bool {
	subject.len() <= MAX_HEADER_VALUE_LEN && !subject.chars().any(char::is_control)
}

fn parse_optional_string(value: &Value) -> Result<Option<String>, ()> {
	if value.is_null() {
		return Ok(None);
	}
	let Some(text) = value.as_str() else {
		return Err(());
	};
	Ok(Some(text.to_string()))
}

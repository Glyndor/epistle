//! `Thread/get` (RFC 8621 section 3.1), and `Thread/changes` from the journal:
//! it records emails, so each arrival and removal is turned into what it did
//! to the thread of that email.

use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use serde_json::{Value, json};
use uuid::Uuid;

use super::super::super::Principal;
use super::super::super::state::ApiState;
use super::super::limits::MAX_OBJECTS_IN_GET;
use crate::imap::changelog::{Change, Entry, Object, Op};
use crate::imap::mailbox::Snapshot;
use crate::imap::threads::Threads;

/// Hand every stored message of the account to `visit`. A mailbox that cannot
/// be opened, or a listing that cannot be read, is an error: the messages
/// would be taken for gone.
fn each_message(
	state: &ApiState,
	account: &str,
	mut visit: impl FnMut(Uuid, SystemTime),
) -> Result<(), &'static str> {
	let data_dir = state.data_dir();
	let listing = crate::imap::mailbox::list_checked(data_dir, account);
	if listing.error.is_some() {
		return Err("serverFail");
	}
	for mailbox in listing.names {
		let snapshot = match Snapshot::open(data_dir, account, &mailbox, state.crypto()) {
			Ok(snapshot) => snapshot,
			// Removed since the listing.
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
			Err(_) => return Err("serverFail"),
		};
		for message in snapshot.messages() {
			visit(message.id(), message.internal_date);
		}
	}
	Ok(())
}

/// The arrivals and removals of `entries` as changes to threads, under the
/// same object kind. The error is the method error to answer with:
/// `cannotCalculateChanges` when a removed email has no saved thread, so the
/// thread it left cannot be named.
pub(super) fn entries(
	state: &ApiState,
	account: &str,
	entries: &[Entry],
) -> Result<Vec<Entry>, &'static str> {
	let mut alive = HashSet::new();
	each_message(state, account, |id, _| {
		alive.insert(id);
	})?;
	let threads = Threads::current(state.data_dir(), account, state.crypto())
		.map_err(|_| "serverUnavailable")?;
	// The emails of the changes first: on an account with many messages still
	// without a thread, theirs are the ones this answer cannot do without.
	let mut named = Vec::new();
	for entry in entries {
		let change = &entry.change;
		// A change of keywords does not change a Thread.
		if change.object != Object::Email || change.op == Op::Updated {
			continue;
		}
		let email = Uuid::parse_str(&change.id).map_err(|_| "cannotCalculateChanges")?;
		let thread = match threads.of(email) {
			Some(thread) => thread,
			// Stored where the threads are not listed from: none is known.
			None if alive.contains(&email) => continue,
			None => return Err("cannotCalculateChanges"),
		};
		named.push((entry.position, change.op, email, thread));
	}
	let live: HashSet<Uuid> = alive.iter().filter_map(|id| threads.of(*id)).collect();
	let mut out = Vec::new();
	for (position, op, email, thread) in named {
		let op = match op {
			Op::Created if thread == email => Op::Created,
			Op::Destroyed if !live.contains(&thread) => Op::Destroyed,
			_ => Op::Updated,
		};
		out.push(Entry {
			position,
			change: Change {
				object: Object::Email,
				op,
				id: thread.to_string(),
			},
		});
	}
	Ok(out)
}

/// `Thread/get`: the emails of each thread, oldest first. Without `ids`, or
/// with `null`, every thread of the account, the one with the oldest email
/// first, or `requestTooLarge` past `maxObjectsInGet` of them (RFC 8620
/// section 5.1).
pub(in crate::api::jmap) fn thread_get(
	state: &ApiState,
	principal: &Principal,
	args: &Value,
	call_id: &str,
) -> Value {
	let account = match super::admitted_account(state, principal, args, call_id) {
		Ok(account) => account,
		Err(refusal) => return refusal,
	};
	// Absent and null ask for all of them.
	let wanted: Option<Vec<&str>> = args.get("ids").filter(|v| !v.is_null()).map(|ids| {
		let ids = ids.as_array().into_iter().flatten();
		ids.filter_map(Value::as_str).collect()
	});
	let mut members: HashMap<Uuid, Vec<(SystemTime, Uuid)>> = wanted
		.iter()
		.flatten()
		.filter_map(|id| Uuid::parse_str(id).ok())
		.map(|id| (id, Vec::new()))
		.collect();
	if wanted.is_none() || !members.is_empty() {
		let mut messages = Vec::new();
		if let Err(reason) =
			each_message(state, &account, |id, arrived| messages.push((arrived, id)))
		{
			return json!(["error", { "type": reason }, call_id]);
		}
		let Ok(threads) = Threads::current(state.data_dir(), &account, state.crypto()) else {
			return json!(["error", { "type": "serverUnavailable" }, call_id]);
		};
		for (arrived, id) in messages {
			let Some(thread) = threads.of(id) else {
				continue;
			};
			let emails = match wanted {
				None => Some(members.entry(thread).or_default()),
				Some(_) => members.get_mut(&thread),
			};
			if let Some(emails) = emails {
				emails.push((arrived, id));
			}
		}
	}
	let ids: Vec<String> = match wanted {
		Some(ids) => ids.into_iter().map(str::to_string).collect(),
		None if members.len() > MAX_OBJECTS_IN_GET => {
			return json!(["error", { "type": "requestTooLarge" }, call_id]);
		}
		None => {
			let mut threads: Vec<((SystemTime, Uuid), Uuid)> = members
				.iter()
				.filter_map(|(thread, emails)| Some((*emails.iter().min()?, *thread)))
				.collect();
			threads.sort_unstable();
			threads
				.into_iter()
				.map(|(_, thread)| thread.to_string())
				.collect()
		}
	};
	let mut list = Vec::new();
	let mut not_found = Vec::new();
	for id in &ids {
		let emails = Uuid::parse_str(id)
			.ok()
			.and_then(|thread| members.get_mut(&thread))
			.filter(|emails| !emails.is_empty());
		match emails {
			Some(emails) => {
				// An email filed in more than one mailbox is listed once, under its
				// earliest arrival: the duplicates need not be next to each other.
				emails.sort_unstable();
				let mut seen = HashSet::new();
				emails.retain(|(_, email)| seen.insert(*email));
				let emails: Vec<String> = emails.iter().map(|(_, e)| e.to_string()).collect();
				list.push(json!({ "id": id, "emailIds": emails }));
			}
			None => not_found.push(json!(id)),
		}
	}
	let thread_state =
		super::thread_get_state(state.data_dir(), &account).unwrap_or_else(|| "0".to_string());
	json!([
		"Thread/get",
		{ "accountId": account, "state": thread_state, "list": list, "notFound": not_found },
		call_id,
	])
}

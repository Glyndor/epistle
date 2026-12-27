//! JMAP Email/set: create, update (keywords + mailbox move) and destroy of
//! stored messages (RFC 8621). Email/copy is in [`copy`].

use serde_json::{Value, json};

use super::super::Principal;
use super::super::state::ApiState;
use super::state;
use crate::imap::mailbox::{Arrival, Filing};
use crate::imap::threads::Wait;
use crate::util::blocking::may_block;
use crate::util::fs_walk::rooted_write;

pub(super) mod copy;
mod patch;

/// `Email/set` (RFC 8621 §4.6): create, update and destroy. An update
/// changes `keywords` and `mailboxIds`, whole or by patch path.
pub(super) fn email_set(
	state: &ApiState,
	principal: &Principal,
	args: &Value,
	call_id: &str,
	uploads: &super::Uploads,
) -> Value {
	let Some(account) = args.get("accountId").and_then(Value::as_str) else {
		return json!(["error", { "type": "invalidArguments" }, call_id]);
	};
	let Some(view) = state.accounts().into_iter().find(|a| a.name == account) else {
		return json!(["error", { "type": "accountNotFound" }, call_id]);
	};
	if !principal.admits_account(&view.name, &view.addresses) {
		return json!(["error", { "type": "accountNotFound" }, call_id]);
	}
	let expected = match state::if_in_state(args, call_id) {
		Ok(expected) => expected,
		Err(error) => return error,
	};
	let old_state =
		state::email_get_state(state.data_dir(), account).unwrap_or_else(|| "0".to_string());
	// RFC 8621 section 4.6: a call that names a state other than the current one
	// changes nothing. The call holds its account's turn (see `set_lock`), so
	// another JMAP `/set` cannot change the state between this check and the
	// changes below. An `Email/copy` into or out of the account takes the same
	// turn, and a change by IMAP or by a delivery in that window is not waited for.
	if expected.is_some_and(|expected| expected != old_state) {
		return json!(["error", { "type": "stateMismatch" }, call_id]);
	}
	let mut created = serde_json::Map::new();
	let mut not_created = serde_json::Map::new();
	// One wait for the thread lock, however many emails the call makes.
	let wait = Wait::default();
	if let Some(create) = args.get("create").and_then(Value::as_object) {
		let known = super::remote_usage::usage_is_known(state, account, &view.addresses);
		for (cid, spec) in create {
			if !known {
				not_created.insert(cid.clone(), json!({ "type": "serverUnavailable" }));
				continue;
			}
			let sources = super::email_build::Sources {
				data_dir: state.data_dir(),
				account,
				crypto: state.crypto(),
				uploads,
				limit: state.max_message_size(),
				spent: std::cell::Cell::new(0),
			};
			match create_email(
				spec,
				&sources,
				state.max_message_size(),
				state.quota_for_account(account),
				&wait,
			) {
				Ok(info) => {
					created.insert(cid.clone(), info);
				}
				Err(error) => {
					not_created.insert(cid.clone(), error);
				}
			}
		}
	}
	let mut updated = serde_json::Map::new();
	let mut not_updated = serde_json::Map::new();
	// One Email/set teaches at most one command's worth of lessons.
	let mut lessons = state
		.training()
		.map(crate::antispam::training_queue::TrainingQueue::command_budget)
		.unwrap_or_default();
	if let Some(update) = args.get("update").and_then(Value::as_object) {
		for (id, patch) in update {
			match apply_email_update(state, account, id, patch, &mut lessons) {
				Ok(()) => {
					updated.insert(id.clone(), Value::Null);
				}
				Err(reason) => {
					not_updated.insert(id.clone(), json!({ "type": reason }));
				}
			}
		}
	}
	let mut destroyed = Vec::new();
	let mut not_destroyed = serde_json::Map::new();
	if let Some(ids) = args.get("destroy").and_then(Value::as_array) {
		for id in ids.iter().filter_map(Value::as_str) {
			match destroy_email(
				state.data_dir(),
				account,
				id,
				state.crypto(),
				state.deleted_retention_days(),
			) {
				Ok(()) => destroyed.push(Value::String(id.to_string())),
				Err(reason) => {
					not_destroyed.insert(id.to_string(), json!({ "type": reason }));
				}
			}
		}
	}
	let new_state =
		state::email_get_state(state.data_dir(), account).unwrap_or_else(|| "0".to_string());
	json!([
		"Email/set",
		{ "accountId": account, "oldState": old_state, "newState": new_state,
		  "created": created, "notCreated": not_created,
		  "updated": updated, "notUpdated": not_updated,
		  "destroyed": destroyed, "notDestroyed": not_destroyed },
		call_id,
	])
}

/// Whether storing `bytes` more would take `account` past its storage quota,
/// counted as the upload and IMAP count it, with the bytes that uploads in
/// flight have reserved. `None` means the account has no limit.
fn over_quota(
	data_dir: &std::path::Path,
	account: &str,
	crypto: &crate::storage::MessageCrypto,
	quota: Option<u64>,
	bytes: usize,
) -> bool {
	quota.is_some_and(|limit| {
		super::blobs::account_usage_bytes(data_dir, account, crypto)
			.saturating_add(crate::smtp::quota::reserved_bytes(data_dir, account))
			.saturating_add(bytes as u64)
			> limit
	})
}

/// Store `raw` in `mailbox`, with its thread saved, when the account stays within its quota. The
/// check and the write run under the account's admission lock, the one IMAP
/// APPEND and delivery take, so parallel requests of one account share a
/// single admission. The error is the JMAP SetError type to answer with.
///
/// The runtime worker is handed over while waiting for that lock and working
/// under it. The thread is saved before the message is stored, so a failure
/// stores nothing, and the wait for the thread lock is the long one of the
/// call, not that of a delivery.
#[allow(clippy::too_many_arguments)]
fn append_within_quota(
	data_dir: &std::path::Path,
	account: &str,
	mailbox: &str,
	flags: &[crate::imap::mailbox::Flag],
	filing: Filing<'_>,
	raw: &[u8],
	crypto: &crate::storage::MessageCrypto,
	quota: Option<u64>,
) -> Result<(uuid::Uuid, Option<uuid::Uuid>), &'static str> {
	may_block(
		|| -> Result<(uuid::Uuid, Option<uuid::Uuid>), &'static str> {
			let lock = crate::smtp::quota::delivery_lock_for(data_dir, account);
			let _admission = lock.lock().unwrap_or_else(|e| e.into_inner());
			if over_quota(data_dir, account, crypto, quota, raw.len()) {
				return Err("overQuota");
			}
			let how = Arrival { date: None, filing };
			match crate::imap::mailbox::append_filed(
				data_dir, account, mailbox, flags, how, raw, crypto,
			) {
				Ok(stored) => Ok(stored),
				Err(error) if crate::imap::threads::is_unsaved(&error) => Err("serverUnavailable"),
				Err(_) => Err("serverFail"),
			}
		},
	)
}

/// Create a message from a JMAP Email object (Email/set create): build the
/// RFC 5322 message (RFC 8621 section 4.6) and store it in the target
/// mailbox. The error is the SetError to answer with.
fn create_email(
	spec: &Value,
	sources: &super::email_build::Sources<'_>,
	max_message_size: usize,
	quota: Option<u64>,
	wait: &Wait,
) -> Result<Value, Value> {
	let (data_dir, account, crypto) = (sources.data_dir, sources.account, sources.crypto);
	let mailbox = spec
		.get("mailboxIds")
		.and_then(Value::as_object)
		.and_then(|m| m.iter().find(|(_, v)| v.as_bool() == Some(true)))
		.map(|(name, _)| name.clone())
		.unwrap_or_else(|| "INBOX".to_string());
	let flags: Vec<crate::imap::mailbox::Flag> = {
		let mut out: Vec<crate::imap::mailbox::Flag> = Vec::new();
		if let Some(kw) = spec.get("keywords").and_then(Value::as_object) {
			for (k, v) in kw {
				if v.as_bool() != Some(true) {
					continue;
				}
				out.push(keyword_to_flag(k).map_err(|reason| json!({ "type": reason }))?);
			}
		}
		out
	};
	let raw = super::email_build::build(spec, sources, max_message_size)?;
	let filing = Filing::Required { source: None, wait };
	let (id, thread) = append_within_quota(
		data_dir, account, &mailbox, &flags, filing, &raw, crypto, quota,
	)
	.map_err(|reason| json!({ "type": reason }))?;
	let thread = thread.ok_or_else(|| json!({ "type": "serverFail" }))?;
	Ok(json!({
		"id": id.to_string(),
		"blobId": id.to_string(),
		"threadId": thread.to_string(),
		"size": raw.len(),
	}))
}

/// Remove a message by id (Email/set destroy). The message is archived when
/// `retention_days` is set, as an IMAP EXPUNGE archives it.
fn destroy_email(
	data_dir: &std::path::Path,
	account: &str,
	id: &str,
	crypto: &crate::storage::MessageCrypto,
	retention_days: u64,
) -> Result<(), &'static str> {
	let uuid = uuid::Uuid::parse_str(id).map_err(|_| "notFound")?;
	let now = crate::imap::archive::current_unix_time();
	for mailbox in crate::imap::mailbox::list(data_dir, account) {
		let Ok(mut snapshot) = crate::imap::mailbox::Snapshot::open_at(
			data_dir,
			account,
			&mailbox,
			crypto,
			retention_days,
			now,
		) else {
			continue;
		};
		let position = snapshot.messages().position(|m| m.id() == uuid);
		if let Some(index) = position {
			let sequence = u32::try_from(index + 1).unwrap_or(u32::MAX);
			return snapshot.remove_at(sequence).map_err(|_| "serverFail");
		}
	}
	Err(unread(data_dir, account, id))
}

/// Remove the copy `id` that a move appended to `mailbox`, without an archive
/// copy: the undo of the append when the source could not be removed. Best
/// effort: a copy that cannot be found or removed is left as it is.
fn take_back(
	data_dir: &std::path::Path,
	account: &str,
	mailbox: &str,
	id: uuid::Uuid,
	crypto: &crate::storage::MessageCrypto,
	retention_days: u64,
) {
	let now = crate::imap::archive::current_unix_time();
	let Ok(mut snapshot) = crate::imap::mailbox::Snapshot::open_at(
		data_dir,
		account,
		mailbox,
		crypto,
		retention_days,
		now,
	) else {
		return;
	};
	let Some(uid) = snapshot.messages().find(|m| m.id() == id).map(|m| m.uid) else {
		return;
	};
	let _ = snapshot.remove_uids_unarchived(&[uid]);
}

/// Apply one `Email/set` update to a message, mapping JMAP keywords to IMAP
/// flags. Returns a JMAP SetError type string on failure.
fn apply_email_update(
	state: &ApiState,
	account: &str,
	id: &str,
	patch: &Value,
	lessons: &mut crate::antispam::training_queue::LessonBudget,
) -> Result<(), &'static str> {
	use crate::imap::mailbox;
	let uuid = uuid::Uuid::parse_str(id).map_err(|_| "notFound")?;
	let patch = patch::EmailPatch::parse(patch)?;

	let data_dir = state.data_dir();
	let crypto = state.crypto();
	let now = crate::imap::archive::current_unix_time();
	for source in mailbox::list(data_dir, account) {
		let Ok(mut snapshot) = mailbox::Snapshot::open_at(
			data_dir,
			account,
			&source,
			crypto,
			state.deleted_retention_days(),
			now,
		) else {
			continue;
		};
		let Some(index) = snapshot.messages().position(|m| m.id() == uuid) else {
			continue;
		};
		let sequence = u32::try_from(index + 1).unwrap_or(u32::MAX);
		// Read the current flags and the message path before any mutation.
		// The path is enough for the training worker, which loads the
		// body itself when it drains its job.
		let (current_flags, message_path) = {
			let message = snapshot.by_sequence(sequence).ok_or("notFound")?;
			(
				message.flags.clone(),
				snapshot.message_path(message).map_err(|_| "serverFail")?,
			)
		};
		// The raw bytes are still needed if the patch is going to APPEND
		// to another mailbox; the STORE case no longer reads them.
		let raw_for_move: std::io::Result<Vec<u8>> = snapshot
			.by_sequence(sequence)
			.ok_or_else(|| std::io::Error::other("no such message"))
			.and_then(|m| snapshot.read(m));
		let flags = patch.flags(&current_flags)?;
		let target = patch.target_mailbox(&source)?;
		// A different target mailbox means move (append there, drop here).
		if let Some(target) = &target
			&& !target.eq_ignore_ascii_case(&source)
		{
			let raw = raw_for_move.map_err(|_| "serverFail")?;
			// The copy is admitted under the account's admission lock, but never
			// refused for the quota: a move adds nothing to the account's usage,
			// since the source is removed below, so a full mailbox can still move
			// mail to the trash. The moved message stays in its thread.
			let (new_id, _) = append_within_quota(
				data_dir,
				account,
				target,
				&flags,
				Filing::CopyOf(uuid),
				&raw,
				crypto,
				None,
			)?;
			// The source is removed without an archive copy, whatever the retention
			// window, as an IMAP MOVE removes it: the appended copy is the message now.
			let source_uid = snapshot.by_sequence(sequence).map(|message| message.uid);
			let result = match source_uid {
				Some(uid) => snapshot
					.remove_uids_unarchived(&[uid])
					.map(|_| ())
					.map_err(|_| "serverFail"),
				None => Err("notFound"),
			};
			// A combined "mark as junk" + "move to Junk" is the natural
			// operation the JMAP client issues, and the source message
			// has already been removed by the time we get here. Replay
			// the transitions against the destination message so the
			// training worker reads the copy that actually carries the new
			// flag set. The path is derived from the new id rather than
			// looked up through the mailbox snapshot (which would race
			// with the rename).
			if let Some(queue) = state.training()
				&& result.is_ok()
			{
				let keyword = patch
					.sets_keywords()
					.then(|| crate::imap::junk_trainer::junk_signal(&current_flags, &flags))
					.flatten();
				let moved = crate::imap::junk_moves::move_signal_for(
					&crate::imap::special_use::Roles::load(data_dir, account),
					&source,
					target,
					true,
				);
				// One message teaches one verdict: the move wins when the
				// two disagree, and nothing is queued twice when they agree.
				if let Some(signal) = moved.or(keyword)
					&& let Some(dir) = mailbox::mailbox_dir(data_dir, account, target)
				{
					crate::imap::junk_moves::enqueue_move(
						queue,
						account,
						signal,
						&dir,
						&[new_id],
						lessons,
					);
				}
			}
			// The copy made above is taken back so that the retry of the call does
			// not make a second one, and only while the source is seen to be
			// there: once it is gone, or out of sight, the copy may be the only one.
			if result.is_err() && rooted_write::metadata(data_dir, &message_path).is_ok() {
				take_back(
					data_dir,
					account,
					target,
					new_id,
					crypto,
					state.deleted_retention_days(),
				);
			}
			return result;
		}
		if patch.sets_keywords() {
			let updated = snapshot
				.store_flags(sequence, flags)
				.map_err(|_| "serverFail")?;
			// The same decision IMAP STORE takes on a `$Junk` / `$NotJunk`
			// change. The queue never waits, so the reply does not depend
			// on it.
			if let Some(queue) = state.training() {
				crate::imap::junk_trainer::enqueue_junk_transition_within(
					queue,
					account,
					&current_flags,
					updated,
					message_path,
					lessons,
				);
			}
			return Ok(());
		}
		return Ok(());
	}
	Err(unread(data_dir, account, id))
}

/// The SetError type for a message no mailbox gave: `notFound` only when no
/// mailbox can hold it.
fn unread(data_dir: &std::path::Path, account: &str, id: &str) -> &'static str {
	match super::objects::may_exist(data_dir, account, [id]) {
		true => "serverFail",
		false => "notFound",
	}
}

/// Map a JMAP keyword to an IMAP flag, or `Err` for unsupported keywords.
///
/// The four fixed JMAP keywords (`$seen`, `$answered`, `$flagged`, `$draft`)
/// map to the matching IMAP system flags, in any letter case: keywords are
/// case-insensitive (RFC 8621 section 4.1.1). Any other `$keyword` token is
/// validated against the IMAP atom rules (see
/// [`crate::imap::keyword::validate`]) and turned into a [`Flag::Keyword`]
/// when valid; an invalid token returns `Err` so the caller can refuse
/// the call with `invalidProperties` rather than silently dropping the
/// flag the client sent.
fn keyword_to_flag(keyword: &str) -> Result<crate::imap::mailbox::Flag, &'static str> {
	use crate::imap::mailbox::Flag;
	match keyword.to_ascii_lowercase().as_str() {
		"$seen" => Ok(Flag::Seen),
		"$answered" => Ok(Flag::Answered),
		"$flagged" => Ok(Flag::Flagged),
		"$draft" => Ok(Flag::Draft),
		_ => Flag::parse(keyword).ok_or("invalidProperties"),
	}
}

#[cfg(test)]
mod tests;

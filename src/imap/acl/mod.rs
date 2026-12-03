//! IMAP Access Control Lists (RFC 4314).
//!
//! Per-mailbox rights for identifiers, stored one `identifier rights` line per
//! entry in an `.acl` sidecar beside the mailbox. The mailbox owner (the
//! account itself) implicitly holds [`ALL_RIGHTS`] and is never stored, so an
//! ACL can never lock the owner out — administer rights cannot be revoked from
//! the owner.
//!
//! Beside the sidecar sits `.acl.account-id`, one line with the identifier the
//! account held when the ACL was written. It is a file of its own because a
//! release that does not know it would read an extra line of `.acl` as an
//! entry. An ACL whose identifier differs from the one the account's
//! directory holds now was written for another owner of the name and grants
//! nothing; one with no identifier file is read as it always was.

use std::fs;
use std::path::PathBuf;

use super::mailbox::mailbox_dir;
use crate::directory_store::{AccountId, marker_id};

/// The full RFC 4314 rights set the server recognises and grants the owner:
/// lookup, read, seen, write, insert, post, create, delete-messages,
/// delete-mailbox, expunge, administer.
pub const ALL_RIGHTS: &str = "lrswipkxtea";

/// The ACL sidecar path for a mailbox (beside it, not inside `new/`).
fn acl_path(data_dir: &std::path::Path, account: &str, mailbox: &str) -> Option<PathBuf> {
	let new_dir = mailbox_dir(data_dir, account, mailbox)?;
	Some(new_dir.parent()?.join(".acl"))
}

/// The file that names the account the sidecar `acl` was written for.
fn owner_path(acl: &std::path::Path) -> PathBuf {
	acl.with_file_name(".acl.account-id")
}

/// Whether the sidecar `acl` was written for an account other than the one
/// the directory of `account` belongs to now. Without both identifiers there
/// is nothing to compare, and the name decides.
fn written_for_another(data_dir: &std::path::Path, account: &str, acl: &std::path::Path) -> bool {
	let Ok(text) = fs::read_to_string(owner_path(acl)) else {
		return false;
	};
	let Ok(recorded) = text.trim().parse::<AccountId>() else {
		return false;
	};
	marker_id(data_dir, account).is_some_and(|current| current != recorded)
}

/// Record, beside the sidecar `acl`, the identifier of `account`; with none,
/// drop a record an earlier owner left.
fn record_owner(data_dir: &std::path::Path, account: &str, acl: &std::path::Path) {
	let path = owner_path(acl);
	let result = match marker_id(data_dir, account) {
		Some(id) => crate::storage::write_secret(&path, format!("{id}\n").as_bytes()),
		None => remove(&path),
	};
	if let Err(error) = result {
		tracing::warn!(
			account = %crate::log_id::account(account),
			%error,
			"cannot record the account identifier of an ACL"
		);
	}
}

/// Remove a file; one that is not there is already removed.
fn remove(path: &std::path::Path) -> std::io::Result<()> {
	match fs::remove_file(path) {
		Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
		_ => Ok(()),
	}
}

/// Whether every character of `rights` is a recognised RFC 4314 right.
pub fn valid_rights(rights: &str) -> bool {
	rights.chars().all(|c| ALL_RIGHTS.contains(c))
}

/// Canonicalise a rights string to [`ALL_RIGHTS`] order with duplicates
/// removed, so stored and reported rights are stable.
fn canonical(rights: &str) -> String {
	ALL_RIGHTS.chars().filter(|c| rights.contains(*c)).collect()
}

/// Read the stored ACL entries (identifier, rights) for a mailbox, in file
/// order. The owner is not included.
pub fn get(data_dir: &std::path::Path, account: &str, mailbox: &str) -> Vec<(String, String)> {
	let Some(path) = acl_path(data_dir, account, mailbox) else {
		return Vec::new();
	};
	let Ok(text) = fs::read_to_string(&path) else {
		return Vec::new();
	};
	if written_for_another(data_dir, account, &path) {
		return Vec::new();
	}
	text.lines()
		.filter_map(|line| {
			let (id, rights) = line.split_once(' ')?;
			if id.is_empty() || rights.is_empty() {
				return None;
			}
			Some((id.to_string(), rights.to_string()))
		})
		.collect()
}

/// The rights an identifier holds on a mailbox: the owner always holds
/// [`ALL_RIGHTS`]; any other identifier holds only what is stored (empty if
/// none) — fail closed.
pub fn rights_of(data_dir: &std::path::Path, account: &str, mailbox: &str, id: &str) -> String {
	if id == account {
		return ALL_RIGHTS.to_string();
	}
	get(data_dir, account, mailbox)
		.into_iter()
		.find(|(stored, _)| stored == id)
		.map(|(_, rights)| rights)
		.unwrap_or_default()
}

/// Set (replacing) the rights for an identifier. A `+`/`-` prefix adds or
/// removes the listed rights relative to the current set; otherwise the set is
/// replaced. Removing all rights deletes the entry. The owner cannot be
/// modified. Returns the resulting rights string.
pub fn set(
	data_dir: &std::path::Path,
	account: &str,
	mailbox: &str,
	id: &str,
	mod_rights: &str,
) -> std::io::Result<String> {
	if id == account {
		// The owner's rights are immutable; report them unchanged.
		return Ok(ALL_RIGHTS.to_string());
	}
	let (op, body) = match mod_rights.strip_prefix(['+', '-']) {
		Some(body) => (mod_rights.as_bytes()[0], body),
		None => (b'=', mod_rights),
	};
	let mut entries = get(data_dir, account, mailbox);
	let current = entries
		.iter()
		.find(|(stored, _)| stored == id)
		.map(|(_, r)| r.clone())
		.unwrap_or_default();
	let next: String = match op {
		b'+' => canonical(&format!("{current}{body}")),
		b'-' => current.chars().filter(|c| !body.contains(*c)).collect(),
		_ => canonical(body),
	};
	entries.retain(|(stored, _)| stored != id);
	if !next.is_empty() {
		entries.push((id.to_string(), next.clone()));
	}
	write(data_dir, account, mailbox, &entries)?;
	Ok(next)
}

/// Remove an identifier's ACL entry entirely. The owner cannot be removed.
pub fn delete(
	data_dir: &std::path::Path,
	account: &str,
	mailbox: &str,
	id: &str,
) -> std::io::Result<()> {
	if id == account {
		return Ok(());
	}
	let mut entries = get(data_dir, account, mailbox);
	entries.retain(|(stored, _)| stored != id);
	write(data_dir, account, mailbox, &entries)
}

/// Persist the ACL entries for a mailbox, replacing the sidecar atomically.
fn write(
	data_dir: &std::path::Path,
	account: &str,
	mailbox: &str,
	entries: &[(String, String)],
) -> std::io::Result<()> {
	let path =
		acl_path(data_dir, account, mailbox).ok_or_else(|| std::io::Error::other("bad mailbox"))?;
	if entries.is_empty() {
		remove(&owner_path(&path))?;
		return remove(&path);
	}
	let body: String = entries
		.iter()
		.map(|(id, rights)| format!("{id} {rights}\n"))
		.collect();
	fs::write(&path, body)?;
	record_owner(data_dir, account, &path);
	Ok(())
}

#[cfg(test)]
mod tests;

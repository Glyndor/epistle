//! Refresh tokens (RFC 6749 section 6) with rotation and reuse detection.
//!
//! They exist only when `[oauth] refresh_token_ttl_secs` is set. Every grant
//! then answers with a refresh token next to the access token, and each use of
//! it returns a new one and retires the old one. A token is 32 bytes from the
//! CSPRNG; only its SHA-256 reaches the disk, in `oauth_refresh.json`, written
//! through the locked store so every process sees the same state.
//!
//! A *family* is the chain of tokens that descend from one grant. Presenting a
//! token that was already rotated means two parties hold it, so the whole
//! family is deleted and both are signed out (RFC 6819 section 5.2.2.3). The
//! price is that a client that retries a refresh whose answer it lost, after
//! the server had rotated, signs itself out; the answer is the same
//! `invalid_grant` as for an unknown token and the user signs in again.
//!
//! A family also ends when the account is disabled, removed or locked, and
//! when its credentials were changed or reset since the grant. Each record keeps
//! the credential mark the account held when the code or device approval was
//! given (`cg:` and the mark, in decimal), so a refresh compares it with the mark
//! the account holds now, whichever path changed the password. A record written
//! before that kept a digest of the password hash instead, and is still compared
//! that way.
//!
//! The identifier the account held when a family began ([`AccountId`]), when it
//! held one, is kept apart, in `oauth_refresh_ids.json` next to the store: a map
//! from family to identifier. It is a file of its own so that a release that
//! does not know it still reads `oauth_refresh.json`, whose records refuse
//! fields they do not know, and ignores the sibling. It is only read and
//! written under the lock of the store, in the same step as the store, with
//! the same atomic write. The removal of an account deletes every family that
//! names the account or holds its identifier ([`forget_account`]), and a refresh
//! is refused when the account with that name holds another identifier now: a
//! family never outlives the account it was granted to, even when a new account
//! takes the name. A family with no entry is judged by the name of its account,
//! as before. The same file keeps the access tokens each family gave that have
//! not expired, so that revoking the family revokes them too ([`revoke`]).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::revocation;
use crate::api::ApiState;
use crate::directory_store::AccountId;

const FILE: &str = "oauth_refresh.json";
/// The sibling that maps each family to the identifier of its account.
const IDS_FILE: &str = "oauth_refresh_ids.json";
/// How many access tokens of one family may be live at once. Ending the family
/// revokes every one of them, so none is dropped from the list: a refresh that
/// would go past this many live ones is refused instead.
pub(super) const MAX_ACCESS_TOKENS: usize = 64;

/// A refresh token is 32 bytes in base64url, 43 characters; anything longer
/// is no token of ours and is refused before it is hashed or the store read.
pub(super) const MAX_REFRESH_TOKEN_CHARS: usize = 128;

/// How many refresh families one account may hold and what happens at the
/// cap. A client keeps one family for its whole life, so a person with ten
/// apps and a few retired devices is far below the default of 50; by default
/// the oldest family makes room for a new one beyond it.
pub(super) struct SessionCap {
	/// The cap in force and the scope that set it; `None` is no cap.
	pub(super) cap: Option<crate::limits::Cap>,
	/// Refuse the new session instead of ending the oldest.
	pub(super) refuse: bool,
}

impl SessionCap {
	/// The cap that applied before it was configurable: 50 families, the
	/// oldest ended to make room.
	#[cfg(test)]
	pub(super) fn legacy() -> Self {
		Self {
			cap: Some(crate::limits::Cap {
				value: crate::limits::DEFAULT_SESSIONS,
				set_by: "the server".into(),
			}),
			refuse: false,
		}
	}
}

/// What starting a family came to.
pub(super) enum Started {
	/// The family was stored, the oldest one ended if the account was full.
	Opened,
	/// The account is at its cap and the policy refuses a new session: how
	/// many it holds and the cap.
	Full {
		held: usize,
		cap: crate::limits::Cap,
	},
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
	/// Keyed by the SHA-256 of the token.
	tokens: HashMap<String, Record>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
	family: String,
	account: String,
	/// The scope the grant carried, space separated.
	scope: String,
	/// The credential the family was begun with: `cg:` and the credential mark, or
	/// an older digest of the password hash; empty when none was kept.
	credential: String,
	expires_at: u64,
	/// Already exchanged for a newer token. Kept until its own expiry so that
	/// presenting it again is recognised as reuse.
	rotated: bool,
}

/// The identifier of the account each family was granted to, for the families
/// whose account held one at the time. A family of an account that held none
/// (one of an external directory), and one begun before the identifier was
/// kept, has no entry.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Ids {
	families: HashMap<String, AccountId>,
	/// The access tokens each family gave that may still be live, oldest first.
	/// A file that predates them has none.
	#[serde(default)]
	access: HashMap<String, Vec<Issued>>,
}

/// An access token a family gave: the SHA-256 of its `jti`, the key the
/// revocation file keeps it under, and the second it expires.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Issued {
	id: String,
	expires_at: u64,
}

impl Issued {
	/// The record of the access token with the identifier `jti`.
	pub(super) fn new(jti: &str, expires_at: u64) -> Self {
		Self {
			id: hash(jti),
			expires_at,
		}
	}
}

/// Keep the access token `issued` for `family`, after the ones that expired
/// by `now`. [`rotate`] refuses a refresh that would go past
/// [`MAX_ACCESS_TOKENS`] live ones, so the list never needs to drop any.
fn remember_access(ids: &mut Ids, family: &str, issued: Issued, now: u64) {
	let kept = ids.access.entry(family.to_string()).or_default();
	kept.retain(|token| token.expires_at > now);
	kept.push(issued);
}

/// The access tokens of `family` still live at `now`, as the revocation file
/// keys them, with their expiry.
fn live_access(ids: &Ids, family: &str, now: u64) -> Vec<(String, u64)> {
	ids.access
		.get(family)
		.into_iter()
		.flatten()
		.filter(|issued| issued.expires_at > now)
		.map(|issued| (issued.id.clone(), issued.expires_at))
		.collect()
}

/// Delete `family`, after revoking the access tokens it gave that are still
/// live. The revocations are written first, in the same locked step, so a
/// failure leaves the family in place for the next attempt.
fn end_family(
	dir: &Path,
	store: &mut Store,
	ids: &Ids,
	family: &str,
	now: u64,
) -> std::io::Result<()> {
	let live = live_access(ids, family, now);
	if !live.is_empty() {
		revocation::record(dir, &live, now)?;
	}
	drop_family(store, family);
	Ok(())
}

/// Read the sibling file; a file that is not there is an empty map, one that
/// cannot be understood is an error, as it is for the store itself.
fn read_ids(dir: &Path) -> std::io::Result<Ids> {
	match std::fs::read(dir.join(IDS_FILE)) {
		Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
			crate::storage::unparsable::json_io_error(
				&dir.join(IDS_FILE).display().to_string(),
				&error,
			)
		}),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Ids::default()),
		Err(error) => Err(error),
	}
}

fn write_ids(dir: &Path, ids: &Ids) -> std::io::Result<()> {
	let text = serde_json::to_string(ids).map_err(std::io::Error::other)?;
	crate::storage::write_secret(&dir.join(IDS_FILE), text.as_bytes())
}

/// What presenting a refresh token came to.
pub(super) enum Outcome {
	/// Exchanged: the account, the scope the family was granted and the
	/// identifier of the account the check bound it to.
	Rotated {
		account: String,
		scope: String,
		account_id: Option<AccountId>,
	},
	/// Unknown, expired or revoked, or its family already holds
	/// [`MAX_ACCESS_TOKENS`] live access tokens.
	Refused,
	/// The request asked for more scope than the family holds; nothing changed.
	ScopeTooWide,
	/// An already rotated token came back: the family is gone.
	Reuse,
	/// The account was disabled, removed or locked, or its password changed.
	AccountChanged,
}

fn hash(token: &str) -> String {
	crate::api::api_keys::sha256_hash(token)
}

/// Change the store and the identifiers beside it under the lock of the store,
/// in three writes with the order a failure cannot hurt:
///
/// 1. the identifiers the step adds, next to the ones already there;
/// 2. the store;
/// 3. the identifiers of the families the store no longer holds.
///
/// The two files are written one after the other, not together. A failure
/// after the first write leaves an identifier whose family does not exist,
/// which the next step drops; one after the second leaves an identifier that
/// the next step drops too. No failure removes the identifier of a family
/// that is still stored, so a family never loses the identifier it was begun
/// with. A step never removes an identifier itself: only the last write does,
/// once the store says the family is gone.
fn edit<R>(dir: &Path, mutate: impl FnOnce(&mut Store, &mut Ids) -> R) -> std::io::Result<R> {
	let name = dir.join(FILE).display().to_string();
	let mut result = None;
	crate::storage::locked::edit_and_commit(
		&dir.join(FILE),
		|text| {
			serde_json::from_str::<Store>(text)
				.map_err(|error| crate::storage::unparsable::json_io_error(&name, &error))
		},
		|store| serde_json::to_string(store).map_err(std::io::Error::other),
		Store::default,
		|store| -> std::io::Result<()> {
			let mut ids = read_ids(dir)?;
			let on_disk = ids.clone();
			result = Some(mutate(store, &mut ids));
			if ids != on_disk {
				write_ids(dir, &ids)?;
			}
			Ok(())
		},
		|store| prune_ids(dir, &store),
	)
	.map_err(|error| std::io::Error::other(format!("{error:?}")))?;
	result.ok_or_else(|| std::io::Error::other("refresh store not edited"))
}

/// Drop the identifiers of the families `store` no longer holds. A failure
/// here costs nothing but the stale entries, which the next step drops.
fn prune_ids(dir: &Path, store: &Store) {
	let Ok(mut ids) = read_ids(dir) else {
		return;
	};
	let live: HashSet<&str> = store.tokens.values().map(|r| r.family.as_str()).collect();
	let before = ids.clone();
	ids.families
		.retain(|family, _| live.contains(family.as_str()));
	ids.access
		.retain(|family, _| live.contains(family.as_str()));
	if ids != before {
		let _ = write_ids(dir, &ids);
	}
}

/// Drop what expired, so the file does not grow with the age of the server.
fn sweep(store: &mut Store, now: u64) {
	store.tokens.retain(|_, record| record.expires_at > now);
}

fn drop_family(store: &mut Store, family: &str) {
	store.tokens.retain(|_, record| record.family != family);
}

/// The first token of a new family and what it is bound to.
#[derive(Clone, Copy)]
pub(super) struct FirstToken<'a> {
	pub(super) token: &'a str,
	pub(super) family: &'a str,
	pub(super) account: &'a str,
	/// The identifier the account holds now, when it holds one.
	pub(super) account_id: Option<AccountId>,
	pub(super) scope: &'a str,
	/// What the family is bound to, as made by [`mark_record`].
	pub(super) credential: &'a str,
	/// The access token that goes with this refresh token.
	pub(super) access: &'a Issued,
}

/// Start a family for `account`: store `token` as its first member. When the
/// account is already at its cap, the family that expires first is deleted to
/// make room, or the new one is refused, as `session` says. The count and the
/// insert are one step under the store's lock, so racing grants admit exactly
/// the cap.
pub(super) fn start_family(
	dir: &Path,
	first: &FirstToken<'_>,
	expires_at: u64,
	now: u64,
	session: &SessionCap,
) -> std::io::Result<Started> {
	let FirstToken {
		token,
		family,
		account,
		account_id,
		scope,
		credential,
		access,
	} = *first;
	edit(dir, |store, ids| {
		sweep(store, now);
		let mut latest: HashMap<String, u64> = HashMap::new();
		for record in store.tokens.values().filter(|r| r.account == account) {
			let end = latest.entry(record.family.clone()).or_insert(0);
			*end = (*end).max(record.expires_at);
		}
		if let Some(cap) = &session.cap {
			if session.refuse || cap.value == 0 {
				if latest.len() as u64 >= cap.value {
					return Started::Full {
						held: latest.len(),
						cap: cap.clone(),
					};
				}
			} else {
				while latest.len() as u64 >= cap.value {
					let Some(oldest) = latest
						.iter()
						.min_by_key(|(_, end)| **end)
						.map(|(family, _)| family.clone())
					else {
						break;
					};
					latest.remove(&oldest);
					drop_family(store, &oldest);
				}
			}
		}
		store.tokens.insert(
			hash(token),
			Record {
				family: family.to_string(),
				account: account.to_string(),
				scope: scope.to_string(),
				credential: credential.to_string(),
				expires_at,
				rotated: false,
			},
		);
		if let Some(id) = account_id {
			ids.families.insert(family.to_string(), id);
		}
		remember_access(ids, family, access.clone(), now);
		Started::Opened
	})
}

/// Whether the store holds `presented`, read without the lock: a guess at a
/// refresh token must not cost a locked write. `Ok(false)` only when absence is
/// confirmed: the token is empty or too long to be one of ours, the store does
/// not exist, or it was read and does not list the token. A store that cannot
/// be read or parsed is an `Err`, never "absent", so a real token is not
/// reported as handled when nothing could be looked at.
fn holds(dir: &Path, presented: &str) -> std::io::Result<bool> {
	if presented.is_empty() || presented.len() > MAX_REFRESH_TOKEN_CHARS {
		return Ok(false);
	}
	let bytes = match std::fs::read(dir.join(FILE)) {
		Ok(bytes) => bytes,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};
	let store = serde_json::from_slice::<Store>(&bytes).map_err(|error| {
		crate::storage::unparsable::json_io_error(&dir.join(FILE).display().to_string(), &error)
	})?;
	Ok(store.tokens.contains_key(&hash(presented)))
}

/// The tokens an exchange hands out: the refresh token that replaces the
/// presented one, and the access token that goes with it.
pub(super) struct Next<'a> {
	pub(super) token: &'a str,
	pub(super) access: &'a Issued,
}

/// Exchange `presented` for `next`, in one locked step. `still_valid` is given
/// the name of the account of a record, the identifier its family was begun
/// with and its credential marker, and answers `None` when the family may not
/// go on, or `Some` of the identifier it is bound to from now on (see
/// [`bind`]); a family that had none is bound to the one the check names, so
/// it is judged by it from the next exchange. `scope_ok` says whether the
/// scope the family grants covers what the request asked for.
pub(super) fn rotate(
	dir: &Path,
	presented: &str,
	next: Next<'_>,
	ttl: u64,
	now: u64,
	still_valid: impl FnOnce(&str, Option<AccountId>, &str) -> Option<Option<AccountId>>,
	scope_ok: impl FnOnce(&str) -> bool,
) -> std::io::Result<Outcome> {
	if !holds(dir, presented)? {
		return Ok(Outcome::Refused);
	}
	edit(dir, |store, ids| -> std::io::Result<Outcome> {
		sweep(store, now);
		let key = hash(presented);
		let Some(record) = store.tokens.get(&key).cloned() else {
			return Ok(Outcome::Refused);
		};
		if record.rotated {
			end_family(dir, store, ids, &record.family, now)?;
			return Ok(Outcome::Reuse);
		}
		let held = ids.families.get(&record.family).copied();
		let Some(bound) = still_valid(&record.account, held, &record.credential) else {
			end_family(dir, store, ids, &record.family, now)?;
			return Ok(Outcome::AccountChanged);
		};
		if !scope_ok(&record.scope) {
			return Ok(Outcome::ScopeTooWide);
		}
		if live_access(ids, &record.family, now).len() >= MAX_ACCESS_TOKENS {
			return Ok(Outcome::Refused);
		}
		if let Some(old) = store.tokens.get_mut(&key) {
			old.rotated = true;
		}
		if held.is_none()
			&& let Some(id) = bound
		{
			ids.families.insert(record.family.clone(), id);
		}
		remember_access(ids, &record.family, next.access.clone(), now);
		store.tokens.insert(
			hash(next.token),
			Record {
				expires_at: now.saturating_add(ttl),
				rotated: false,
				..record.clone()
			},
		);
		Ok(Outcome::Rotated {
			account: record.account,
			scope: record.scope,
			account_id: bound,
		})
	})?
}

/// Delete the family `presented` belongs to (RFC 7009), whether it is the
/// current token or an older one, and revoke the access tokens it gave that
/// are still live (RFC 7009 section 2.1). The revocations are written before
/// the family goes, under the same lock, so a failure to write them leaves
/// the family in place for the next attempt. Unknown, empty and oversized
/// tokens change nothing and take no lock: the endpoint has no credential, so
/// a guess must not cost a locked write.
pub(super) fn revoke(dir: &Path, presented: &str, now: u64) -> std::io::Result<()> {
	if !holds(dir, presented)? {
		return Ok(());
	}
	edit(dir, |store, ids| -> std::io::Result<()> {
		sweep(store, now);
		let Some(family) = store.tokens.get(&hash(presented)).map(|r| r.family.clone()) else {
			return Ok(());
		};
		end_family(dir, store, ids, &family, now)
	})?
}

/// Whether the account may still be used through the `api` protocol: it exists,
/// is not disabled, locked or in reset, and is open to `api`. Every account is
/// checked this way, with or without a credential marker.
pub(super) fn account_usable(state: &ApiState, account: &str) -> bool {
	// `accounts()` lists the static and dynamic accounts only; an LDAP account
	// is known to the directory through its fixed credential mark.
	let directory = state.store().handle().current();
	let exists = directory.credential_mark(account).is_some()
		|| state.accounts().iter().any(|a| a.name == account);
	if state.store().is_locked(account) || !exists {
		return false;
	}
	// The same rule as for an access token: an account closed to the `api`
	// protocol may not keep a refresh family that mints one.
	super::access::api_protocol_allowed(state, account)
}

/// The prefix of a record's credential when it holds a credential mark rather
/// than an older digest of the password hash.
const MARK_PREFIX: &str = "cg:";

/// The credential a new family is bound to: the credential mark `mark` the
/// account held when the code or device approval was given.
pub(super) fn mark_record(mark: u64) -> String {
	format!("{MARK_PREFIX}{mark}")
}

/// Whether the credential a record kept still holds. A `cg:` credential holds
/// only when its digits are exactly the mark the account holds now (`mark`), so
/// a malformed one, or a record of an account with no mark, is refused. Any
/// other credential is an older fingerprint, compared with the account's
/// fingerprint now.
fn credential_holds(state: &ApiState, account: &str, credential: &str, mark: Option<u64>) -> bool {
	match credential.strip_prefix(MARK_PREFIX) {
		Some(digits) => mark.is_some_and(|mark| mark.to_string() == digits),
		None => matches_marker(state.store().credential_fingerprint(account), credential),
	}
}

/// Whether the account behind a record may still use it: it is usable (see
/// [`account_usable`]) and the credential the record kept still holds (see
/// [`credential_holds`]). `mark` is the account's credential mark as read from
/// the directory snapshot the caller holds. An older record of an account with
/// no fingerprint (LDAP, receive-only) never matches: when the change cannot be
/// told, the token is refused.
pub(super) fn account_unchanged(
	state: &ApiState,
	account: &str,
	credential: &str,
	mark: Option<u64>,
) -> bool {
	account_usable(state, account) && credential_holds(state, account, credential, mark)
}

/// The identifier a family is bound to after a check, given the one it was
/// begun with (`kept`) and the one the account holds now (`current`). A family
/// that kept one goes on only for the account that holds it now, so a new
/// account that took the name of a removed one is not the account the family
/// was granted to. One that kept none (begun before the identifier was kept)
/// is judged by its name and is bound to the identifier the account holds now.
pub(super) fn bind(
	kept: Option<AccountId>,
	current: Option<AccountId>,
) -> Option<Option<AccountId>> {
	match kept {
		Some(kept) => (current == Some(kept)).then_some(Some(kept)),
		None => Some(current),
	}
}

/// Whether the marker an account gives now is the one a record kept. Absent
/// and empty markers match nothing, not even each other.
pub(super) fn matches_marker(now: Option<String>, kept: &str) -> bool {
	!kept.is_empty() && now.is_some_and(|now| !now.is_empty() && now == kept)
}

/// Whether `record`, of a family begun with the identifier `held`, was granted
/// to the account `name` or to the one that holds `id`.
fn belongs_to(record: &Record, held: Option<AccountId>, name: &str, id: Option<AccountId>) -> bool {
	record.account.eq_ignore_ascii_case(name) || id.is_some_and(|id| held == Some(id))
}

/// The store as the disk has it: `None` when there is none, an error when it
/// cannot be understood.
fn read_store(dir: &Path) -> std::io::Result<Option<Store>> {
	match std::fs::read(dir.join(FILE)) {
		Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
			crate::storage::unparsable::json_io_error(&dir.join(FILE).display().to_string(), &error)
		}),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(error),
	}
}

/// Whether the store and the identifiers beside it can be read, so that a
/// removal which is about to destroy data finds out before it starts. Either
/// file being absent is fine; either being unreadable is not, whatever the
/// other holds.
pub(crate) fn check(dir: &Path) -> std::io::Result<()> {
	read_ids(dir)?;
	read_store(dir)?;
	Ok(())
}

/// Delete every refresh family granted to the account `name`, and every one
/// begun with the identifier `id`, whatever name it was issued under: what the
/// removal of an account does so that no family outlives the account. Returns
/// how many tokens were deleted. A data directory with no store, and a store
/// with none of the account's, are left untouched; a store or a sibling that
/// cannot be read is an error, so the removal does not go on as if the account
/// held no family.
///
/// The account must be reserved by a removal when this is called: no family
/// of it begins from then on (see `issue::grant_tokens`), which is what makes
/// the look at the files before the lock enough to know there is nothing to
/// delete. That look only spares a write; what is deleted is chosen again
/// inside the lock, from what is there then. The identifiers of the families
/// it deletes go with the last write of the step, not before the store is
/// written.
pub(crate) fn forget_account(
	dir: &Path,
	name: &str,
	id: Option<AccountId>,
) -> std::io::Result<usize> {
	// Without the lock: this only decides whether there is anything to write.
	let ids = read_ids(dir)?;
	let Some(store) = read_store(dir)? else {
		return Ok(0);
	};
	let ours = |record: &Record, ids: &Ids| {
		belongs_to(record, ids.families.get(&record.family).copied(), name, id)
	};
	if !store.tokens.values().any(|record| ours(record, &ids)) {
		return Ok(0);
	}
	edit(dir, |store, ids| {
		let doomed: HashSet<String> = store
			.tokens
			.values()
			.filter(|record| ours(record, ids))
			.map(|record| record.family.clone())
			.collect();
		let before = store.tokens.len();
		store
			.tokens
			.retain(|_, record| !doomed.contains(&record.family));
		before - store.tokens.len()
	})
}

/// Number of live records in the store. Test-only.
#[cfg(test)]
pub(super) fn live_records(dir: &Path) -> usize {
	std::fs::read_to_string(dir.join(FILE))
		.ok()
		.and_then(|text| serde_json::from_str::<Store>(&text).ok())
		.map_or(0, |store| store.tokens.len())
}

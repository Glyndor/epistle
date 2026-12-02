//! The account identifier written next to a vacation setting.
//!
//! `.vacation.json` lives in the directory of the account it belongs to, which
//! goes away with the account. The identifier covers the directory that does
//! not: one put back from a copy, or left behind by a removal that was cut
//! short, under a name another account holds now.
//!
//! The file is the setting and two more keys, `state` (see `versioned`) and
//! `account_id`. A reader of the old shape ignores them, because
//! [`VacationSetting`] does not deny unknown fields, and the JMAP object is
//! built from the setting alone. A file without `account_id` reads for any
//! holder of the name; one without `state` is given a state on its first read.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::VacationSetting;
use crate::directory_store::AccountId;

/// What the file holds.
#[derive(Serialize)]
struct Stamped<'a> {
	#[serde(flatten)]
	setting: &'a VacationSetting,
	state: Uuid,
	#[serde(skip_serializing_if = "Option::is_none")]
	account_id: Option<AccountId>,
}

/// The keys of the file that are not part of the setting.
#[derive(Deserialize)]
struct Owner {
	#[serde(default)]
	state: Option<Uuid>,
	#[serde(default, deserialize_with = "crate::directory_store::stored_id")]
	account_id: Option<AccountId>,
}

/// What a file held: the setting, the state of the write that produced it
/// (none for a file from before states existed) and the identifier of the
/// account it was written for (none for a file from before identifiers).
pub(super) struct Stored {
	pub(super) setting: VacationSetting,
	pub(super) state: Option<Uuid>,
	pub(super) account_id: Option<AccountId>,
}

/// The bytes of `setting` under `state`, with `account_id` next to it, when
/// there is one.
pub(super) fn encode(
	setting: &VacationSetting,
	state: Uuid,
	account_id: Option<AccountId>,
) -> serde_json::Result<Vec<u8>> {
	serde_json::to_vec(&Stamped {
		setting,
		state,
		account_id,
	})
}

/// What `bytes` hold, unless it was written for an account that held a
/// different identifier than `current`: then the name has changed hands and
/// the setting is not this account's.
pub(super) fn decode(
	bytes: &[u8],
	current: Option<AccountId>,
) -> serde_json::Result<Option<Stored>> {
	let setting: VacationSetting = serde_json::from_slice(bytes)?;
	let owner: Owner = serde_json::from_slice(bytes)?;
	Ok(
		crate::directory_store::same_owner(owner.account_id, current).then_some(Stored {
			setting,
			state: owner.state,
			account_id: owner.account_id,
		}),
	)
}

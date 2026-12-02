//! The account identifier written next to a vacation setting.
//!
//! `.vacation.json` lives in the directory of the account it belongs to, which
//! goes away with the account. The identifier covers the directory that does
//! not: one put back from a copy, or left behind by a removal that was cut
//! short, under a name another account holds now.
//!
//! The file is the setting and one more key. A reader of the old shape ignores
//! it, because [`VacationSetting`] does not deny unknown fields, and the JMAP
//! object is built from the setting alone.

use serde::{Deserialize, Serialize};

use super::VacationSetting;
use crate::directory_store::AccountId;

/// What the file holds.
#[derive(Serialize)]
struct Stamped<'a> {
	#[serde(flatten)]
	setting: &'a VacationSetting,
	#[serde(skip_serializing_if = "Option::is_none")]
	account_id: Option<AccountId>,
}

/// The one key of the file that is not part of the setting.
#[derive(Deserialize)]
struct Owner {
	#[serde(default, deserialize_with = "crate::directory_store::stored_id")]
	account_id: Option<AccountId>,
}

/// The bytes of `setting` with `account_id` next to it, when there is one.
pub(super) fn encode(
	setting: &VacationSetting,
	account_id: Option<AccountId>,
) -> serde_json::Result<Vec<u8>> {
	serde_json::to_vec(&Stamped {
		setting,
		account_id,
	})
}

/// The setting in `bytes`, unless it was written for an account that held a
/// different identifier than `current`: then the name has changed hands and
/// the setting is not this account's.
pub(super) fn decode(
	bytes: &[u8],
	current: Option<AccountId>,
) -> serde_json::Result<Option<VacationSetting>> {
	let setting: VacationSetting = serde_json::from_slice(bytes)?;
	let owner: Owner = serde_json::from_slice(bytes)?;
	Ok(crate::directory_store::same_owner(owner.account_id, current).then_some(setting))
}

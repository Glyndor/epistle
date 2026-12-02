//! A record as it is written to a log file: the record, and the identifier of
//! the account it names, when there is one.
//!
//! The identifier is not a field of [`DeliveryRecord`]: it is added to the
//! line when the record is written, so the readers (`epistle delivery`, the
//! API) keep their shape and every writer of a record is untouched. A reader
//! built from this shape ignores the extra key, the way an older release
//! does, because the record carries no `deny_unknown_fields`.

use serde::Serialize;

use super::DeliveryRecord;
use crate::directory_store::AccountId;

/// What one line holds.
#[derive(Serialize)]
struct Stamped<'a> {
	#[serde(flatten)]
	record: &'a DeliveryRecord,
	#[serde(skip_serializing_if = "Option::is_none")]
	account_id: Option<AccountId>,
}

/// The JSON of `record` with `account_id` next to its `account`. The
/// identifier is dropped when the record names no account.
pub(super) fn json(
	record: &DeliveryRecord,
	account_id: Option<AccountId>,
) -> serde_json::Result<Vec<u8>> {
	serde_json::to_vec(&Stamped {
		record,
		account_id: account_id.filter(|_| record.account.is_some()),
	})
}

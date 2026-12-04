//! A record as it is read from a log file: the record, and the identifier of
//! the account it names, when the line kept one.
//!
//! [`DeliveryRecord`] has no such field, so that the writers of a record and
//! the readers that only show it keep their shape; the identifier is read
//! beside it for the readers that decide who may see the record.

use serde::Deserialize;

use super::DeliveryRecord;
use crate::directory_store::AccountId;

/// What one line holds.
#[derive(Deserialize)]
pub(super) struct Stored {
	#[serde(flatten)]
	pub(super) record: DeliveryRecord,
	/// Absent in a line an older release wrote and for an account that had
	/// none; a value that is not an identifier reads as absent.
	#[serde(default, deserialize_with = "crate::directory_store::stored_id")]
	pub(super) account_id: Option<AccountId>,
}

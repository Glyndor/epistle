//! What is kept of the alarms of one account: a file in the account's folder,
//! beside `account.id`, which no client reaches.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::PER_DAY;

/// The file, under the account's folder, of the alarms already sent.
const STATE: &str = "alarms-sent.json";

/// The keys of the alarms sent, with the time each was sent (epoch seconds),
/// and the count of the day.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct State {
	/// Whom the record was written for. Another holder of the name reads it as
	/// no record.
	#[serde(default)]
	pub(super) holder: String,
	pub(super) sent: BTreeMap<String, i64>,
	/// For each key, the time from which its alarm can no longer be due.
	#[serde(default)]
	pub(super) until: BTreeMap<String, i64>,
	/// The day, in epoch days, `count` is of.
	#[serde(default)]
	day: u64,
	/// The alarm emails delivered on `day`.
	#[serde(default)]
	count: usize,
	/// Set on a record that took the place of one that did not parse: the time
	/// it was started. An alarm due before it is not sent, as it may have gone
	/// out already.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub(super) since: Option<i64>,
}

impl State {
	/// The record that takes the place, at `now`, of one that did not parse.
	pub(super) fn replacement(now: i64) -> Self {
		Self {
			since: Some(now),
			..Self::default()
		}
	}

	/// The keys sent, for tests to add to.
	#[cfg(test)]
	pub(super) fn sent_mut(&mut self) -> &mut BTreeMap<String, i64> {
		&mut self.sent
	}

	/// Whether another alarm email may go out on the day `day`.
	/// A day before the one counted, after the clock was moved back, is still
	/// that one.
	pub(super) fn room_in_day(&self, day: u64) -> bool {
		day > self.day || self.count < PER_DAY
	}

	/// Count one alarm email that was delivered on the day `day`.
	pub(super) fn charge_day(&mut self, day: u64) {
		if day > self.day {
			(self.day, self.count) = (day, 0);
		}
		self.count += 1;
	}
}

/// Why a state file was not read.
#[derive(Debug)]
pub(super) enum Unread {
	/// It does not parse, and never will.
	Damaged(String),
	/// It could not be read this time.
	Failed(String),
}

/// The file of the account whose root is `root`.
pub(super) fn state_path(root: &Path) -> PathBuf {
	root.join(STATE)
}

/// The state at `path`. A missing file is an empty state.
pub(super) fn load(path: &Path) -> Result<State, Unread> {
	match fs::read(path) {
		Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
			let place = crate::storage::unparsable::json_place(&error);
			Unread::Damaged(crate::storage::unparsable::unparsable(
				&path.display().to_string(),
				place,
			))
		}),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
		Err(error) => Err(Unread::Failed(error.to_string())),
	}
}

/// Write `state` to `path`, readable by the server alone, so a reader sees the
/// old state or the new one.
pub(super) fn save(path: &Path, state: &State) -> std::io::Result<()> {
	let bytes = serde_json::to_vec(state).map_err(std::io::Error::other)?;
	crate::storage::write_secret(path, &bytes)
}

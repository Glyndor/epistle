//! The account identifiers kept beside the class bindings.
//!
//! `class-bindings.json` refuses a field it does not know, so an older
//! release would stop reading it if it gained one. The identifier each
//! account name held when its default class was bound lives in a file of its
//! own, `class-binding-ids.json`, which an older release never opens.
//!
//! The file only ever narrows what the bindings give: a name whose binding
//! was made for an account with another identifier is a name that has a new
//! owner, and the new owner does not take the old owner's class. A binding
//! with no entry here (made before identifiers existed, or for an account
//! that had none) is read by name, as it always was, and so is every binding
//! when this file is missing or cannot be read.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::Bindings;
use crate::directory_store::AccountId;

pub(super) const FILE: &str = "class-binding-ids.json";

/// The largest identifiers file read.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The identifiers of the accounts that have a binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Ids {
	/// Account name, as the bindings key it, to the identifier the account
	/// held when the binding was made.
	#[serde(default)]
	pub accounts: BTreeMap<String, AccountId>,
}

impl Ids {
	/// Bring the identifiers in line with an edit that changed the bindings
	/// from `before` to `after`. A binding that is new or changed takes the
	/// identifier `resolve` gives for its account (none when it gives none);
	/// one that did not change keeps what was recorded for it; one that is
	/// gone takes its identifier with it.
	pub(super) fn follow(
		&mut self,
		before: &Bindings,
		after: &Bindings,
		resolve: impl Fn(&str) -> Option<AccountId>,
	) {
		let mut next = BTreeMap::new();
		for (name, class) in &after.accounts {
			let id = match before.accounts.get(name) == Some(class) {
				true => self.accounts.get(name).copied(),
				false => resolve(name),
			};
			if let Some(id) = id {
				next.insert(name.clone(), id);
			}
		}
		self.accounts = next;
	}

	/// Whether the binding of `name` was made for an account other than
	/// `current`. Without both identifiers there is nothing to compare, and
	/// the name decides.
	pub(super) fn is_former_owner(&self, name: &str, current: Option<AccountId>) -> bool {
		match (self.accounts.get(name), current) {
			(Some(bound), Some(now)) => *bound != now,
			_ => false,
		}
	}
}

/// Read the identifiers under `data_dir`: none when the file is missing, is
/// not a plain file, is too large or is malformed. A file that cannot be
/// read is logged and ignored, never an error: it can only add a check.
pub(super) fn load(data_dir: &Path) -> Ids {
	load_checked(data_dir).unwrap_or_default()
}

/// Like [`load`], but `None` when the file is there and cannot be used, so a
/// writer can leave it alone instead of replacing it with what it knows now,
/// which would forget the holders it names.
pub(super) fn load_checked(data_dir: &Path) -> Option<Ids> {
	let path = data_dir.join(FILE);
	match std::fs::symlink_metadata(&path) {
		Ok(meta) if meta.file_type().is_file() => {}
		Ok(_) => {
			tracing::warn!("the class binding identifiers are not a plain file; ignored");
			return None;
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(Ids::default()),
		Err(error) => {
			tracing::warn!(%error, "the class binding identifiers are unreadable; ignored");
			return None;
		}
	}
	let read = crate::evidence::checkpoint::read_bounded(&path, MAX_BYTES);
	let parsed = read.map_err(|error| error.to_string()).and_then(|bytes| {
		serde_json::from_slice(&bytes.unwrap_or_default()).map_err(|error| {
			let place = crate::storage::unparsable::json_place(&error);
			crate::storage::unparsable::unparsable(FILE, place)
		})
	});
	match parsed {
		Ok(ids) => Some(ids),
		Err(error) => {
			tracing::warn!(%error, "the class binding identifiers are unreadable; ignored");
			None
		}
	}
}

/// Write `ids` under `data_dir` at `0600`, or remove the file when there
/// are none.
pub(super) fn save(data_dir: &Path, ids: &Ids) -> std::io::Result<()> {
	let path = data_dir.join(FILE);
	if ids.accounts.is_empty() {
		return match std::fs::remove_file(&path) {
			Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
			_ => Ok(()),
		};
	}
	let bytes = serde_json::to_vec_pretty(ids).map_err(std::io::Error::other)?;
	crate::storage::write_secret(&path, &bytes)
}

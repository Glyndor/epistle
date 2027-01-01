//! The locked read-mutate-write path for `AccountStore`'s dynamic set.
//!
//! Sits in a sibling so `mod.rs` stays under the per-file code-line
//! budget. Every mutator on [`super::AccountStore`] (`add`,
//! `set_password_hash`, `remove`, `set_disabled`, `replace_account`,
//! every `super::mutators` entry point) routes through the
//! [`crate::storage::locked::edit`] helper so a sibling CLI process
//! and the running server cannot lose each other's writes; the
//! closure re-reads the on-disk state under the sibling `flock` and
//! applies the mutation to that fresh state.

use crate::storage::locked::{EditError, edit_and_commit};

use super::{AccountStore, DynamicFile, StoreError};

/// Format the on-disk bytes for `accounts.toml`, sealing every
/// cleartext TOTP secret under at-rest encryption on the way out.
/// Lives at module scope so the `Fn` signature it satisfies can
/// capture `&AccountStore` without a separate lifetime parameter
/// on each callsite.
pub(super) fn serialize_dynamic_file(
	store: &AccountStore,
	state: &DynamicFile,
) -> std::io::Result<String> {
	let sealed = store
		.sealed_for_disk(&state.accounts)
		.map_err(|error| std::io::Error::other(error.to_string()))?;
	toml::to_string_pretty(&DynamicFile {
		accounts: sealed,
		removals: state.removals.clone(),
	})
	.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))
}

impl AccountStore {
	/// Run `mutate` under the cross-process lock on
	/// `accounts.toml` with the latest on-disk state rehydrated into
	/// `state`, write it, and replace the in-memory mirror with the
	/// post-write state before the lock is released, so two threads
	/// mutating through `&self` cannot leave the mirror older than the
	/// file. The closure's return type is the shared `StoreError` so a
	/// validation failure under the lock surfaces a typed error
	/// rather than a string.
	pub(super) fn mutate_store<F>(&self, mutate: F) -> Result<(), StoreError>
	where
		F: FnOnce(&mut DynamicFile) -> Result<(), StoreError>,
	{
		self.mutate_store_except(None, mutate)
	}

	/// [`mutate_store`](Self::mutate_store) for the removal of `removing`: an
	/// account being removed may not be moved or removed by any other write,
	/// only by the one that names it here.
	pub(super) fn mutate_store_except<F>(
		&self,
		removing: Option<&str>,
		mutate: F,
	) -> Result<(), StoreError>
	where
		F: FnOnce(&mut DynamicFile) -> Result<(), StoreError>,
	{
		edit_and_commit(
			&self.path,
			|text| {
				toml::from_str::<DynamicFile>(text)
					.map(super::normalize::file)
					.map_err(|error| {
						crate::storage::unparsable::toml_io_error("the accounts file", text, &error)
					})
			},
			|state| serialize_dynamic_file(self, state),
			DynamicFile::default,
			|state: &mut DynamicFile| apply(state, removing, mutate),
			|state| self.refresh_after_write(state),
		)
		.map_err(|error| match error {
			EditError::Io(io) => StoreError::Io(io),
			EditError::Mutate(store) => store,
		})
	}

	/// [`mutate_store`](Self::mutate_store) for a request: it gives up, with
	/// [`std::io::ErrorKind::TimedOut`] and nothing written, when the lock
	/// stays taken.
	pub(super) fn mutate_store_bounded<F>(&self, mutate: F) -> Result<(), StoreError>
	where
		F: FnOnce(&mut DynamicFile) -> Result<(), StoreError>,
	{
		let _lock = crate::directory_store::second_factor::lock_bounded(&self.path)
			.map_err(StoreError::Io)?;
		let text = crate::directory_store::reload_api::read_state(&self.path)?;
		let parsed: DynamicFile = toml::from_str(&text).map_err(|error| {
			StoreError::Invalid(crate::storage::unparsable::unparsable(
				"accounts.toml",
				crate::storage::unparsable::toml_place(&text, &error),
			))
		})?;
		let mut state = super::normalize::file(parsed);
		apply(&mut state, None, mutate)?;
		let written = serialize_dynamic_file(self, &state).map_err(StoreError::Io)?;
		let written = crate::storage::write_secret(&self.path, written.as_bytes());
		// A write that is in place is what the file says, durable or not.
		if written.as_ref().err().is_none_or(crate::storage::renamed) {
			self.refresh_after_write(state);
		}
		written.map_err(StoreError::Io)
	}

	/// Replace the in-memory dynamic-account mirror with the
	/// post-write state and rebuild the directory handle so the next
	/// authentication or resolution call sees the change without
	/// going through the file watcher.
	fn refresh_after_write(&self, new_state: DynamicFile) {
		// Published only now that the write succeeded, so a creation or a
		// removal that failed leaves the identifiers the log uses as they were.
		// Under the mirror's lock too, so a load cannot publish the list this replaces.
		let mut mirror = self.dynamic.write().expect("store lock");
		self.publish_ids(&new_state.accounts);
		*mirror = new_state.accounts;
		drop(mirror);
		self.rebuild_directory();
	}
}

/// `mutate` applied to `state` under the rules every write of the file keeps.
fn apply<F>(state: &mut DynamicFile, removing: Option<&str>, mutate: F) -> Result<(), StoreError>
where
	F: FnOnce(&mut DynamicFile) -> Result<(), StoreError>,
{
	let held = crate::directory_store::removal::reservation::held(state, removing);
	mutate(state)?;
	crate::directory_store::removal::reservation::untouched(state, &held)
}

#[cfg(test)]
mod tests;

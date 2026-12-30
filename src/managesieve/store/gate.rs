//! The condition a session puts on its script store: the lock on the scripts
//! is waited for, and the session that asked may have lost its right by then.

use super::{ScriptStore, StoreError};

/// Whether whoever opened the store may still act on it.
pub(super) type Gate = Box<dyn Fn() -> bool + Send + Sync>;

impl ScriptStore {
	/// Touch the scripts only while `current` says so. It is asked before the
	/// disk is touched and again once the lock, or the script being read, is
	/// held; a no is [`StoreError::Io`] and nothing is returned or changed.
	pub(crate) fn only_while(mut self, current: impl Fn() -> bool + Send + Sync + 'static) -> Self {
		self.gate = Some(Box::new(current));
		self
	}

	/// Refuse once the condition of [`Self::only_while`] no longer holds.
	pub(super) fn check_gate(&self) -> Result<(), StoreError> {
		match &self.gate {
			Some(current) if !current() => Err(StoreError::Io),
			_ => Ok(()),
		}
	}
}

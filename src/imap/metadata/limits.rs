//! How much an account may keep in annotations, so they cannot grow past what
//! the storage quota of its messages does not count.

/// Octets of one annotation value.
pub const MAX_VALUE_OCTETS: usize = 16 * 1024;
/// Annotations of one mailbox, or of the server level.
pub const MAX_ENTRIES_PER_STORE: usize = 100;
/// Octets one such store takes on disk.
pub const MAX_STORE_OCTETS: u64 = 64 * 1024;
/// Octets all the stores of one account take on disk.
pub const MAX_ACCOUNT_OCTETS: u64 = 1024 * 1024;

/// Why annotations were not stored.
#[derive(Debug)]
pub enum SetError {
	/// A value is over [`MAX_VALUE_OCTETS`].
	ValueTooLarge,
	/// The mailbox or the account would hold more than it may.
	TooMany,
	/// The store could not be written.
	Io(std::io::Error),
}

impl From<std::io::Error> for SetError {
	fn from(error: std::io::Error) -> Self {
		SetError::Io(error)
	}
}

/// How much one store holds.
#[derive(Debug, Clone, Copy)]
pub(super) struct Size {
	entries: usize,
	octets: u64,
}

impl Size {
	/// The size of `entries` as they are written: `entry base64(value)` and a
	/// newline each.
	pub(super) fn of(entries: &[(String, String)]) -> Self {
		let octets = entries
			.iter()
			.map(|(entry, value)| (entry.len() + value.len().div_ceil(3) * 4 + 2) as u64)
			.sum();
		Size {
			entries: entries.len(),
			octets,
		}
	}
}

/// Whether a store may go from `before` to `after`. Only growth is refused,
/// so what was stored over a bound can be removed or made smaller.
/// `other_stores` is the octets of the rest of the account.
pub(super) fn admit(
	before: Size,
	after: Size,
	other_stores: impl FnOnce() -> u64,
) -> Result<(), SetError> {
	if after.entries > before.entries && after.entries > MAX_ENTRIES_PER_STORE {
		return Err(SetError::TooMany);
	}
	if after.octets > before.octets
		&& (after.octets > MAX_STORE_OCTETS
			|| other_stores().saturating_add(after.octets) > MAX_ACCOUNT_OCTETS)
	{
		return Err(SetError::TooMany);
	}
	Ok(())
}

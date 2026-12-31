//! What a second factor keeps beside its secret: the last time step a code was
//! accepted at, and the recovery codes.
//!
//! All of it lives in `second_factor.toml`, apart from `accounts.toml`, so a
//! release that does not know the file leaves it alone. The records of a factor
//! are found by the digest of its secret: they follow an account through a
//! rename, and mean nothing once the secret is replaced or removed.

mod ledger;
mod recovery;
mod store;

#[cfg(test)]
mod tests;

pub(crate) use ledger::Undo;
pub(crate) use ledger::lock_bounded;
pub use ledger::{FILE_NAME, FactorLedger};
pub(crate) use recovery::{LOW_RECOVERY_CODES, issue, split_recovery_code};
pub(crate) use store::NewCodes;

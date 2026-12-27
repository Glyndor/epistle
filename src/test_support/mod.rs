//! Helpers shared by the unit tests of the crate: runtime credentials and the
//! test-process stubs the integration suite also includes by path.

pub(crate) mod accounts;
pub(crate) mod admission;
#[path = "../../tests/common/executable.rs"]
pub(crate) mod executable;
pub(crate) mod fixtures;
pub(crate) mod mailbox;
#[path = "../../tests/common/reaped_group.rs"]
pub(crate) mod reaped_group;
pub(crate) mod sessions;
#[cfg(test)]
mod tests;

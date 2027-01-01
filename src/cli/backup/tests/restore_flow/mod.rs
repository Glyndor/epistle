//! Restore flow: the restore itself, its guards, its preflight checks and the full run.

pub(super) mod held_registry;
pub(super) mod moved_sealed;
pub(super) mod restore;
pub(super) mod restore_guards;
pub(super) mod restore_preflight;
pub(super) mod restore_run;

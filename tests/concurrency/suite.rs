//! Concurrency invariants against production SMTP and filesystem storage.

mod backup;
mod certificate;
mod cli;
#[path = "../common/mod.rs"]
#[allow(dead_code)]
mod common;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod crash;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod crash_trace;
mod credentials;
mod dkim_rotation;
mod domain_removal;
mod import;
mod quota;
mod removal;
mod removal_readers;
mod restore;
mod revocation;
mod revocation_wire;
mod submissions;
mod support;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod undo_release;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod upgrade;
#[path = "../smtp/hostile_smtp/harness.rs"]
#[allow(dead_code)]
mod wire;

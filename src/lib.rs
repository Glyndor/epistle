//! Glyndor mail server library.
//!
//! Headless mail server: SMTP, IMAP and modern email security, exposed
//! through an API and a CLI. This crate hosts all server logic; the binary
//! in `main.rs` is a thin entry point.

// Every public item carries a doc comment as of #753, and this keeps it that
// way. Declared here rather than as a CI flag so it fails at the desk, in the
// same compile that introduced the gap, instead of ten minutes later in a job
// the author has stopped watching.
#![deny(missing_docs)]

pub mod acme;
pub mod address_rules;
pub mod alerts;
pub mod aliases;
pub mod antispam;
pub mod api;
pub mod arc;
pub mod autodiscovery;
pub mod cidr;
pub mod cli;
pub mod clock;
pub mod compose;
pub mod config;
pub mod dane;
pub mod db;
pub mod directory_store;
pub mod dkim;
pub mod dmarc;
pub mod dns;
pub mod dnsbl;
pub mod domain;
pub mod editable;
pub mod evidence;
pub mod forwarding;
#[doc(hidden)]
pub mod fuzzing;
pub mod imap;
pub mod jwt;
pub mod limits;
pub mod log_id;
pub mod managesieve;
pub mod metrics;
pub(crate) mod migrate;
pub mod mtasts;
pub mod net;
pub mod oauth;
pub mod password;
pub(crate) mod pause;
pub mod pop3;
pub mod privdrop;
pub mod queue;
pub mod reports;
pub mod rules;
pub mod sasl;
pub mod search;
pub mod shutdown;
pub mod sieve;
pub mod smtp;
pub mod spf;
pub mod storage;
pub(crate) mod suppression;
pub mod tenant_ids;
pub mod tls;
pub mod tlsrpt;
pub mod totp;
pub(crate) mod updates;
pub mod util;
pub mod webdav;
pub mod webhook;
pub mod wkd;

#[cfg(test)]
mod hostile_public_http;
#[cfg(test)]
mod test_support;

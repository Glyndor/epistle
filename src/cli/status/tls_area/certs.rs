//! The certificates container, when the stack runs one: whether it runs,
//! and what its absence means for the certificate `mail` presents.
//!
//! With `certs` down nothing renews: `mail` keeps serving the certificate it
//! has until it expires, so the item names the container's state and the
//! days the certificate has left, and fails when those days are few.
//!
//! A container that keeps restarting is not up either. `podup ps` reports
//! "running" for a container that exits at start, because the restart policy
//! brings it back within a second, so the container is judged the way
//! `stack certs` judges it: two looks, and the start has to be the same in
//! both (`stack::certs::upness`).
//!
//! A container that stays up but renews nothing is not enough either. The
//! last failed attempt leaves its reason under `<data_dir>/acme/renew.error`,
//! and a pair on disk that is older than the window in which it had to be
//! renewed says the same without leaving a file behind.
//!
//! A container the compose file does not name is the other way round: it
//! renews nothing that the stack can see, and it may still hold the DNS
//! credential, so it is reported.

use std::path::Path;

use super::super::report::{Item, Level};
use super::{DAY, FAIL_DAYS, plural};
use crate::cli::stack::certs::Upness;

/// What the renewal left behind that says it did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Renewal {
	/// The last attempt failed; this is the reason it gave.
	Failed(String),
	/// The pair on disk is older than the window in which it had to be
	/// renewed; this says when it was due.
	Stale(String),
}

impl Renewal {
	/// The text that says what stopped the renewal.
	fn why(&self) -> String {
		match self {
			Renewal::Failed(reason) => format!("the last renewal failed: {reason}"),
			Renewal::Stale(text) => format!("the certificate was not renewed: {text}"),
		}
	}
}

/// What the renewal left behind that says it did not happen: the reason the
/// last attempt gave, or a pair on disk that is older than the window in
/// which it had to be renewed.
///
/// `renew_before_days` is the window the configuration asks for; `None`
/// means the configuration has no `[acme]`, so there is no renewal to judge.
pub(super) fn renewal(
	data_dir: &Path,
	renew_before_days: Option<u64>,
	now: u64,
) -> Option<Renewal> {
	if let Some(error) = crate::acme::renew_request::last_error(data_dir)
		&& !error.trim().is_empty()
	{
		return Some(Renewal::Failed(reason(&error)));
	}
	let window = renew_before_days?;
	stale_pair(data_dir, window, now).map(Renewal::Stale)
}

/// The reason the last attempt gave, without the moment it was made.
fn reason(text: &str) -> String {
	let text = text.trim();
	match text.split_once(' ') {
		Some((stamp, rest)) if stamp.parse::<u64>().is_ok() => rest.trim().to_string(),
		_ => text.to_string(),
	}
}

/// The ACME pair on disk, when it is older than the window in which it had
/// to be renewed: the renewal was due at `notAfter - renew_before_days`, and
/// the pair has not been written since.
fn stale_pair(data_dir: &Path, renew_before_days: u64, now: u64) -> Option<String> {
	let cert = crate::acme::renew::cert_path(data_dir);
	let key = crate::acme::renew::key_path(data_dir);
	if !cert.is_file() || !key.is_file() {
		return None;
	}
	let leaf = match super::read_leaf(&cert) {
		Ok(leaf) => leaf,
		Err(error) => {
			return Some(format!(
				"the pair in {} cannot be read ({error})",
				cert.display()
			));
		}
	};
	let written = std::fs::metadata(&cert).ok()?.modified().ok()?;
	let written = written
		.duration_since(std::time::UNIX_EPOCH)
		.ok()?
		.as_secs();
	let not_after = u64::try_from(leaf.not_after).ok()?;
	let due = not_after.saturating_sub(renew_before_days.saturating_mul(86_400));
	if now < due || written >= due {
		return None;
	}
	let age = (now - written) / 86_400;
	let overdue = (now - due) / 86_400;
	Some(format!(
		"the pair was written {age} days ago and the renewal was due {overdue} days ago"
	))
}

/// The item for the certificates container, with `remaining` seconds left on
/// the certificate in service.
pub(super) fn item(upness: &Upness, renewal: Option<&Renewal>, remaining: i64) -> Item {
	let left = days_left(remaining);
	match upness {
		Upness::Up => match renewal {
			None => Item::new(
				"certs",
				Level::Ok,
				format!("the certificates container renews the certificate; {left}"),
			),
			Some(renewal) => Item::new(
				"certs",
				level(remaining, false),
				format!(
					"the certificates container runs, but {}; {left}",
					renewal.why()
				),
			),
		},
		Upness::Down(text) => Item::new(
			"certs",
			level(remaining, false),
			format!(
				"the certificates container {text}, so nothing renews: mail serves the certificate \
				 it has, {left}; `epistle stack up` starts it"
			),
		),
		Upness::Unsteady(text) => Item::new(
			"certs",
			level(remaining, false),
			format!(
				"the certificates container {text}, so the renewal is not guaranteed: mail serves \
				 the certificate it has, {left}; `epistle stack logs certs` says why"
			),
		),
		Upness::Unreadable(error) => Item::new(
			"certs",
			level(remaining, false),
			format!(
				"the certificates container could not be read ({error}), so nothing renews: mail \
				 serves the certificate it has, {left}; `epistle stack up` starts it"
			),
		),
	}
}

/// The days the certificate in service has left, as the items say it.
fn days_left(remaining: i64) -> String {
	if remaining > 0 {
		format!("{} left", plural(remaining / DAY))
	} else {
		"already expired".to_string()
	}
}

/// The renewal item of a split stack: the certificates container renews the
/// certificate, so the item names it and is not `ok` while it does not run.
/// A renewal that failed, or a pair that was not renewed in time, says so
/// instead of reporting the certificate as renewed.
pub(super) fn split_renewal(upness: &Upness, renewal: Option<&Renewal>, remaining: i64) -> Item {
	match upness {
		Upness::Up => match renewal {
			None => Item::new(
				"renewal",
				Level::Ok,
				"renewed by ACME, in the certificates container",
			),
			Some(renewal) => Item::new(
				"renewal",
				level(remaining, false),
				format!(
					"the certificates container runs, but {}; {}",
					renewal.why(),
					days_left(remaining)
				),
			),
		},
		Upness::Down(text) => Item::new(
			"renewal",
			level(remaining, false),
			format!(
				"the certificates container {text}, so nothing renews the certificate: mail \
				 serves the one it has"
			),
		),
		Upness::Unsteady(text) => Item::new(
			"renewal",
			level(remaining, false),
			format!(
				"the certificates container {text}, so the renewal is not guaranteed: mail serves \
				 the one it has"
			),
		),
		Upness::Unreadable(error) => Item::new(
			"renewal",
			level(remaining, false),
			format!(
				"the certificates container could not be read ({error}), so nothing renews the \
				 certificate: mail serves the one it has"
			),
		),
	}
}

/// The renewal item of a stack that renews in `mail`: ACME renews it, and a
/// renewal that failed, or a pair that was not renewed in time, says so
/// instead of reporting the certificate as renewed.
pub(super) fn whole_renewal(renewal: Option<&Renewal>, remaining: i64) -> Item {
	match renewal {
		None => Item::new("renewal", Level::Ok, "renewed by ACME"),
		Some(renewal) => Item::new(
			"renewal",
			level(remaining, false),
			format!("{}; {}", renewal.why(), days_left(remaining)),
		),
	}
}

/// The item for a certificates container the compose file does not name,
/// but that runs: it may still hold the DNS credential and the ACME account
/// key, and nothing else reports it.
pub(super) fn orphan_item() -> Item {
	Item::new(
		"certs",
		Level::Warn,
		"a certificates container the compose file does not name is running: it may still hold \
		 the DNS credential and the ACME account key; `epistle stack up` removes it",
	)
}

/// How bad a state that does not renew is: a certificate close to its expiry
/// fails, a container that runs is fine.
fn level(remaining: i64, running: bool) -> Level {
	if remaining < FAIL_DAYS * DAY {
		Level::Fail
	} else if running {
		Level::Ok
	} else {
		Level::Warn
	}
}

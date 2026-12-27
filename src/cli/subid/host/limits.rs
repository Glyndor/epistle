//! The limits a move stays within, read from `/etc/login.defs` and the
//! account databases: the subordinate id ranges and the ids of real users
//! and groups.

use super::super::mover::Limits;
use super::read_table;

/// The ranges shadow uses when `/etc/login.defs` does not set them (shadow's
/// login.defs(5): SUB_UID_MIN 100000, SUB_UID_MAX 600100000).
const DEFAULT_MAX: u64 = 600_100_000;
const DEFAULT_MIN: u64 = 100_000;

/// Read the limits. A missing login.defs takes the defaults. A missing or
/// unreadable passwd or group is an error: with no list of real ids, a block
/// that holds a real user's id could not be refused.
pub(super) fn read() -> Result<Limits, String> {
	let defs = read_table("/etc/login.defs")?;
	let passwd = read_required("/etc/passwd")?;
	let group = read_required("/etc/group")?;
	Ok(from_tables(&defs, &passwd, &group))
}

/// The limits that the texts of login.defs, passwd and group give.
pub(super) fn from_tables(defs: &str, passwd: &str, group: &str) -> Limits {
	Limits {
		uid: (
			def(defs, "SUB_UID_MIN", DEFAULT_MIN),
			def(defs, "SUB_UID_MAX", DEFAULT_MAX),
		),
		gid: (
			def(defs, "SUB_GID_MIN", DEFAULT_MIN),
			def(defs, "SUB_GID_MAX", DEFAULT_MAX),
		),
		real: third_fields(passwd).chain(third_fields(group)).collect(),
	}
}

/// The text of a file that must exist: a missing or unreadable one is an error.
pub(super) fn read_required(path: &str) -> Result<String, String> {
	std::fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))
}

/// The value of `key` in login.defs text: the last line that sets it to a
/// number, or `default`.
pub(super) fn def(text: &str, key: &str, default: u64) -> u64 {
	text.lines()
		.filter_map(|line| {
			let mut fields = line.split_whitespace();
			if fields.next() != Some(key) {
				return None;
			}
			fields.next()?.parse::<u64>().ok()
		})
		.next_back()
		.unwrap_or(default)
}

/// The third colon-separated field of each line that has one that is a
/// number: the uid of an `/etc/passwd` entry, the gid of an `/etc/group` one.
pub(super) fn third_fields(text: &str) -> impl Iterator<Item = u64> + '_ {
	text.lines()
		.filter_map(|line| line.split(':').nth(2)?.parse::<u64>().ok())
}

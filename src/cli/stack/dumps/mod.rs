//! The database dumps the stack takes for itself before a change it cannot
//! undo without them: `stack update` before the new server migrates the
//! schema, `db upgrade` before the new major takes over. They live under
//! `data_dir/backups` as `<name>-<UTC timestamp>-<id>.sql.gz`, mode 0600 (a dump
//! holds password hashes and keys), and only the newest few are kept. A
//! `stack update` that came back healthy removes the dumps it took, and a
//! verified `db upgrade` the one it took, since nothing is left to roll back
//! to. The id is a UUID v7 without hyphens, so two dumps taken in the same
//! second never share a file; the timestamp stays for the reader. Dumps named
//! `<name>-<UTC timestamp>.sql.gz` by an earlier build are still listed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// How many `pre-*` dumps are kept; older ones are deleted.
pub(super) const KEEP: usize = 3;

/// The directory the dumps live in.
pub(super) fn dir(data_dir: &Path) -> PathBuf {
	data_dir.join("backups")
}

/// Write `sql` gzipped as `<name>-<timestamp>-<id>.sql.gz` and delete all but
/// the newest [`KEEP`] `pre-*` dumps. Returns the path written.
pub(in crate::cli) fn keep(
	data_dir: &Path,
	name: &str,
	sql: &[u8],
	now: SystemTime,
) -> std::io::Result<PathBuf> {
	let dir = dir(data_dir);
	std::fs::create_dir_all(&dir)?;
	let id = uuid::Uuid::now_v7().simple();
	let path = dir.join(format!("{name}-{}-{id}.sql.gz", stamp(now)));
	let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
	encoder.write_all(sql)?;
	crate::storage::write_secret(&path, &encoder.finish()?)?;
	prune(&dir, KEEP)?;
	Ok(path)
}

/// Delete all but the newest `keep` `pre-*.sql.gz` files in `dir`. The
/// timestamp in the name sorts as text in time order; dumps of the same
/// second are told apart by their id, which is not read as a time.
pub(super) fn prune(dir: &Path, keep: usize) -> std::io::Result<()> {
	let mut dumps = listed(dir, "pre-")?;
	while dumps.len() > keep {
		std::fs::remove_file(dumps.remove(0))?;
	}
	Ok(())
}

/// Delete the dumps `stack update` took, named `pre-<version>-<timestamp>`,
/// and report how many went. The dumps `db upgrade` takes
/// (`pre-db-upgrade-*`) stay: their version is not digits and dots.
pub(super) fn remove_update(data_dir: &Path) -> std::io::Result<usize> {
	let dir = dir(data_dir);
	let mut removed = 0;
	for path in listed(&dir, "pre-")? {
		let version = path
			.file_name()
			.and_then(|name| name.to_str())
			.and_then(|name| name.strip_prefix("pre-"))
			.and_then(|rest| rest.split('-').next())
			.unwrap_or_default();
		if !version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.') {
			std::fs::remove_file(&path)?;
			removed += 1;
		}
	}
	Ok(removed)
}

/// The `.sql.gz` files in `dir` whose name starts with `prefix`, oldest
/// first by the timestamp at the end of the name, then by id.
fn listed(dir: &Path, prefix: &str) -> std::io::Result<Vec<PathBuf>> {
	let mut found: Vec<((String, String), PathBuf)> = Vec::new();
	for entry in std::fs::read_dir(dir)? {
		let path = entry?.path();
		let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
			continue;
		};
		if let Some(stem) = name.strip_suffix(".sql.gz")
			&& name.starts_with(prefix)
		{
			found.push((order(stem), path));
		}
	}
	found.sort();
	Ok(found.into_iter().map(|(_, path)| path).collect())
}

/// The timestamp and the id of a dump named `<name>-<timestamp>-<id>` or,
/// by an earlier build, `<name>-<timestamp>` (the id is then empty).
fn order(stem: &str) -> (String, String) {
	let mut parts = stem.rsplit('-');
	let last = parts.next().unwrap_or_default();
	if last.len() == 32
		&& last.bytes().all(|byte| byte.is_ascii_hexdigit())
		&& let Some(before) = parts.next()
		&& is_stamp(before)
	{
		return (before.to_string(), last.to_string());
	}
	(last.to_string(), String::new())
}

/// Whether `text` has the shape of [`stamp`]'s output.
fn is_stamp(text: &str) -> bool {
	let bytes = text.as_bytes();
	bytes.len() == 16
		&& bytes[8] == b'T'
		&& bytes[15] == b'Z'
		&& bytes[..8]
			.iter()
			.chain(&bytes[9..15])
			.all(u8::is_ascii_digit)
}

/// `YYYYMMDDTHHMMSSZ` for `now`, in UTC.
fn stamp(now: SystemTime) -> String {
	let secs = now
		.duration_since(SystemTime::UNIX_EPOCH)
		.map(|elapsed| elapsed.as_secs() as i64)
		.unwrap_or(0);
	let (year, month, day) = crate::webdav::rrule::civil_from_secs(secs);
	let of_day = secs.rem_euclid(86_400);
	format!(
		"{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
		of_day / 3600,
		of_day % 3600 / 60,
		of_day % 60
	)
}

/// The newest dump whose name starts with `prefix`, if any.
pub(super) fn newest(data_dir: &Path, prefix: &str) -> Option<PathBuf> {
	listed(&dir(data_dir), prefix).ok()?.pop()
}

#[cfg(test)]
mod tests;

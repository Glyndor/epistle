//! Persist ingested reports as JSONL and prune old days.
//!
//! Layout under `data_dir`:
//!
//! ```text
//! reports/
//!   dmarc/{YYYYMMDD}/{org}.jsonl
//!   tlsrpt/{YYYYMMDD}/{org}.jsonl
//!   tlsrpt-outbound/{YYYYMMDD}/{recipient-domain}.jsonl
//! ```
//!
//! One JSON object per line. The directory is created on demand; missing
//! parent dirs are tolerated and created. The org name is the sanitised
//! `organization-name` / `org_name` from the parsed document, so a slash
//! in an org name still produces a single-segment filename.
//!
//! That name is chosen by the server that sent the report, so the number
//! of names one day directory may hold is capped: past [`MAX_ORG_NAMES`]
//! every further report is stored under [`OTHER_ORG`], which keeps the
//! bytes and stops the number of files.
//!
//! [`prune`] drops day directories whose `YYYYMMDD` is older than
//! `days`. The hourly storage-maintenance task in `src/cli/serve/tasks/mod.rs` calls
//! it with the retention constant from `crate::reports::RETENTION_DAYS`.

use std::io::Write;
use std::path::Path;

use super::Kind;
use crate::util::path_containment::{contained, contained_child, contained_subdir};

/// Most distinct organisation names one day directory may hold.
///
/// The name of a received report is the organisation the sending server
/// wrote in the document, and that server is not authenticated: a day of
/// reports with an invented name each would otherwise leave an unbounded
/// number of files in the day directory.
pub const MAX_ORG_NAMES: usize = 500;

/// The file name that holds the reports of every organisation past
/// [`MAX_ORG_NAMES`]: the bytes are kept, only the number of files stops
/// growing.
pub const OTHER_ORG: &str = "other";

/// Append `report` as one JSON line to
/// `{data_dir}/reports/{kind}/{day}/{org}.jsonl`. `org` must come from
/// [`super::bounds::file_component`], which is what keeps the path inside
/// the day directory. Directories are created on demand at mode `0700`
/// and the JSONL file is opened at mode `0600`, the same shape
/// `src/storage` uses for the mailbox tree.
pub fn append(
	data_dir: &Path,
	kind: Kind,
	day: &str,
	org: &str,
	report: &impl serde::Serialize,
) -> std::io::Result<()> {
	append_to(data_dir, kind.dir_name(), day, org, report)
}

/// [`append`] into any bucket under `{data_dir}/reports/`. The outbound
/// TLS-RPT session journal uses its own bucket ([`OUTBOUND_TLSRPT`]) so it
/// never mixes with the reports other servers send us.
pub(crate) fn append_to(
	data_dir: &Path,
	bucket: &str,
	day: &str,
	org: &str,
	report: &impl serde::Serialize,
) -> std::io::Result<()> {
	let reports = contained(data_dir, &data_dir.join("reports"))?;
	let kind_dir = contained_subdir(&reports, bucket)?;
	let dir = contained_subdir(&kind_dir, day)?;
	std::fs::create_dir_all(&dir)?;
	set_owner_only_dir(&dir)?;
	set_owner_only_dir(dir.parent().expect("kind dir"))?;
	set_owner_only_dir(dir.parent().and_then(|p| p.parent()).expect("reports dir"))?;
	let path = report_path(bucket, &dir, org)?;
	let mut line = serde_json::to_vec(report)
		.map_err(|e| std::io::Error::other(format!("serialize report: {e}")))?;
	line.push(b'\n');
	let mut options = std::fs::OpenOptions::new();
	options.create(true).read(true).append(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut file = options.open(&path)?;
	// Hold the file lock through all writes, including partial-write retries.
	crate::storage::lock::lock_open(&file, &path, false)?;
	file.write_all(&line)
}

/// The file a report of `org` is stored under.
///
/// The name of a received report is the organisation the sending server
/// wrote in the document, and that server is not authenticated. A day of
/// reports with an invented name each would leave an unbounded number of
/// files in the day directory, so past [`MAX_ORG_NAMES`] names every
/// further report is stored under [`OTHER_ORG`]: the bytes are kept and
/// the number of files stops growing. A name that already has its file
/// keeps it.
///
/// The outbound TLS-RPT journal is ours and is not capped: it holds one
/// file per recipient domain, and the report built from that file names
/// the domain its sessions belong to. Two domains share a file only when
/// a journal was written under the shorter name of an older release, and
/// the TLS-RPT sender drops such a file.
fn report_path(bucket: &str, dir: &Path, org: &str) -> std::io::Result<std::path::PathBuf> {
	let path = contained_child(dir, &format!("{org}.jsonl"))?;
	if bucket == OUTBOUND_TLSRPT || path.exists() || count_names(dir) < MAX_ORG_NAMES {
		return Ok(path);
	}
	contained_child(dir, &format!("{OTHER_ORG}.jsonl"))
}

/// How many organisation files the day directory holds.
fn count_names(dir: &Path) -> usize {
	let Ok(entries) = std::fs::read_dir(dir) else {
		return 0;
	};
	entries
		.flatten()
		.filter(|entry| {
			entry
				.path()
				.extension()
				.and_then(|extension| extension.to_str())
				== Some("jsonl")
		})
		.count()
}

/// Force the directory mode to `0700`. A directory that already existed
/// with broader perms (a leftover from a pre-tightening deploy, for
/// example) is normalised on the next write, the same shape the rest of
/// `src/storage` uses for its secrets.
#[cfg(unix)]
fn set_owner_only_dir(path: &Path) -> std::io::Result<()> {
	use std::os::unix::fs::PermissionsExt;
	let metadata = std::fs::metadata(path)?;
	if !metadata.is_dir() {
		return Err(std::io::Error::other(format!(
			"not a directory: {}",
			path.display()
		)));
	}
	let current = metadata.permissions().mode() & 0o777;
	if current != 0o700 {
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
	}
	Ok(())
}

#[cfg(not(unix))]
fn set_owner_only_dir(_path: &Path) -> std::io::Result<()> {
	Ok(())
}

/// Bucket of the TLS sessions our own outbound deliveries recorded, read by
/// the daily TLS-RPT report sender (`crate::tlsrpt::send`).
pub(crate) const OUTBOUND_TLSRPT: &str = "tlsrpt-outbound";

/// Remove day directories older than `days` under every report bucket.
/// `today` is the current `YYYYMMDD` string. Days are whole days; a day
/// directory is removed when `today - directory > days`.
pub fn prune(data_dir: &Path, today: &str, days: u32) {
	for bucket in ["dmarc", "tlsrpt", OUTBOUND_TLSRPT] {
		let Ok(root) = contained(data_dir, &data_dir.join("reports").join(bucket)) else {
			continue;
		};
		let Ok(entries) = crate::util::fs_walk::rooted::read_dir(data_dir, &root) else {
			continue;
		};
		for entry in entries.flatten() {
			let day = match entry.file_name().into_string() {
				Ok(s) if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) => s,
				_ => continue,
			};
			if day_diff(today, &day) > days as i64 {
				let _ = std::fs::remove_dir_all(entry.path());
			}
		}
	}
}

/// Number of days `day` is before `today`, clamped at 0 when `day` is
/// not a valid `YYYYMMDD`. We compute it via Unix seconds so the
/// arithmetic survives month and year boundaries.
pub(crate) fn day_diff(today: &str, day: &str) -> i64 {
	let (Some(t), Some(d)) = (ymd_to_unix(today), ymd_to_unix(day)) else {
		return 0;
	};
	((t - d) / 86_400).max(0)
}

fn ymd_to_unix(s: &str) -> Option<i64> {
	if s.len() != 8 || !s.chars().all(|c| c.is_ascii_digit()) {
		return None;
	}
	let y: i64 = s[..4].parse().ok()?;
	let m: i64 = s[4..6].parse().ok()?;
	let d: i64 = s[6..8].parse().ok()?;
	let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
	let era = y.div_euclid(400);
	let yoe = y - era * 400;
	let doy = (153 * m + 2) / 5 + d - 1;
	let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	Some((era * 146097 + doe - 719468) * 86_400)
}

#[cfg(test)]
mod tests;

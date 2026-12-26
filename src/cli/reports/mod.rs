//! `mail reports`: read what receivers told us via DMARC and TLS-RPT.
//!
//! Walks the JSONL store under `data_dir/reports/{dmarc,tlsrpt}/` for the
//! last `--days` days (default 7) and prints, per policy domain:
//!
//! - the reporters (org names) that sent anything
//! - total rows
//! - failing rows by `source_ip` (top 20), for DMARC
//! - failing sessions by `result_type` and `sending_mta_ip`, for TLS-RPT
//!
//! Plain text, one section per policy domain. The command reads; it never
//! writes to the report store.

use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;

use crate::config::Config;
use crate::dmarc::aggregate::unix_to_day;
use crate::reports::Kind;
use crate::reports::store::day_diff;

fn dir_name(kind: Kind) -> &'static str {
	match kind {
		Kind::Dmarc => "dmarc",
		Kind::TlsRpt => "tlsrpt",
	}
}

fn label(kind: Kind) -> &'static str {
	match kind {
		Kind::Dmarc => "DMARC aggregate reports",
		Kind::TlsRpt => "TLS-RPT reports",
	}
}

/// Number of days back the summary covers. The operator can raise or
/// lower this with `--days`. The retention window in
/// [`crate::reports::RETENTION_DAYS`] is the ceiling.
pub const DEFAULT_DAYS: u32 = 7;

/// Maximum number of `source_ip` rows (DMARC) or `sending_mta_ip` rows
/// (TLS-RPT) printed per domain. The full list is in the JSONL store;
/// the CLI only shows what the operator is likely to act on.
const TOP_N: usize = 20;

/// One CLI summary kind: pick between DMARC and TLS-RPT and walk the
/// matching bucket under `data_dir/reports/`.
///
/// With `json` the summary is one object keyed by kind (`dmarc`,
/// `tlsrpt`), each with `ingested` and a `domains` array.
pub(super) fn run(
	config: &Config,
	days: u32,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let _warnings = crate::util::fs_walk::warning_scope();
	let today = today_unix_days();
	let mut errors = 0;
	let mut sections = serde_json::Map::new();
	for kind in [Kind::Dmarc, Kind::TlsRpt] {
		let written =
			summarise(&config.data_dir, kind, today, days).and_then(|(total, aggregates)| {
				if json {
					sections.insert(dir_name(kind).into(), section_json(total, &aggregates));
					return Ok(());
				}
				write_section_header(out, kind, total)?;
				for agg in &aggregates {
					write_aggregate(out, kind, agg)?;
				}
				if aggregates.is_empty() {
					let _ = writeln!(out, "  (no reports yet)");
				}
				Ok(())
			});
		if let Err(error) = written {
			errors += 1;
			super::style::error(format_args!("{} summary failed: {error}", label(kind)));
		}
	}
	if errors > 0 {
		return ExitCode::FAILURE;
	}
	if json {
		return super::json_out::print(out, &serde_json::Value::Object(sections));
	}
	ExitCode::SUCCESS
}

/// One kind's section of the `--json` summary.
fn section_json(total: usize, aggregates: &[Aggregate]) -> serde_json::Value {
	let domains: Vec<serde_json::Value> = aggregates
		.iter()
		.map(|agg| {
			let ranked = |counts: &HashMap<String, u64>| -> Vec<serde_json::Value> {
				top_n(counts)
					.into_iter()
					.map(|(key, count)| serde_json::json!({ "key": key, "count": count }))
					.collect()
			};
			serde_json::json!({
				"domain": agg.domain, "reporters": agg.reporters, "total_rows": agg.total_rows,
				"failing_by_ip": ranked(&agg.failing_by_ip),
				"failing_by_result": ranked(&agg.failing_by_result),
			})
		})
		.collect();
	serde_json::json!({ "ingested": total, "domains": domains })
}

/// The lines ingested in the window and the per-domain aggregates, sorted
/// by domain. A missing bucket means no reports yet, not an error.
fn summarise(
	data_dir: &Path,
	kind: Kind,
	today: u32,
	days: u32,
) -> std::io::Result<(usize, Vec<Aggregate>)> {
	let bucket = data_dir.join("reports").join(dir_name(kind));
	let entries = match crate::util::fs_walk::rooted::read_dir(data_dir, &bucket) {
		Ok(entries) => entries,
		Err(_) => return Ok((0, Vec::new())),
	};
	let mut total_lines = 0usize;
	for entry in entries.flatten() {
		if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
			continue;
		}
		let day = match entry.file_name().into_string() {
			Ok(s) if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) => s,
			_ => continue,
		};
		if outside_window(today, &day, days) {
			continue;
		}
		for org_entry in crate::util::fs_walk::rooted::read_dir(data_dir, entry.path())
			.into_iter()
			.flatten()
			.flatten()
		{
			if !org_entry.file_type().is_ok_and(|kind| kind.is_file()) {
				continue;
			}
			let path = org_entry.path();
			if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
				continue;
			}
			total_lines += crate::util::fs_walk::rooted::read_to_string(data_dir, &path)
				.map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
				.unwrap_or(0);
		}
	}
	let mut domain_aggregates = read_aggregates(data_dir, &bucket, today, days)?;
	domain_aggregates.sort_by(|a, b| a.domain.cmp(&b.domain));
	Ok((total_lines, domain_aggregates))
}

fn write_section_header(
	out: &mut impl std::io::Write,
	kind: Kind,
	total_lines: usize,
) -> std::io::Result<()> {
	let name = match kind {
		Kind::Dmarc => "DMARC aggregate reports",
		Kind::TlsRpt => "TLS-RPT reports",
	};
	writeln!(out, "{name} ({total_lines} ingested):")
}

#[derive(Default, Debug)]
struct Aggregate {
	/// Policy-published domain.
	domain: String,
	/// Set of org names that sent at least one report.
	reporters: std::collections::BTreeSet<String>,
	/// Total count of rows summed across reports (DMARC `count` field).
	total_rows: u64,
	/// Map of failing-row counts per `source_ip` (DMARC) or per
	/// `sending_mta_ip` (TLS-RPT).
	failing_by_ip: HashMap<String, u64>,
	/// Map of failing-session counts per `result_type` (TLS-RPT only).
	failing_by_result: HashMap<String, u64>,
}

impl Aggregate {
	fn add_dmarc(&mut self, report: &crate::reports::dmarc::DmarcReport) {
		self.domain = report.policy_published.domain.clone();
		self.reporters.insert(report.org_name.clone());
		for row in &report.records {
			self.total_rows = self.total_rows.saturating_add(row.count);
			if is_dmarc_failing(row) {
				add_count(&mut self.failing_by_ip, &row.source_ip, row.count);
			}
		}
	}

	fn add_tlsrpt(&mut self, report: &crate::reports::tlsrpt::TlsReport) {
		self.domain = report
			.policies
			.first()
			.map(|p| p.policy_domain.clone())
			.unwrap_or_default();
		self.reporters.insert(report.organization_name.clone());
		for policy in &report.policies {
			if self.domain.is_empty() {
				self.domain = policy.policy_domain.clone();
			}
			for failure in &policy.failure_details {
				let count = failure.failed_session_count;
				self.total_rows = self.total_rows.saturating_add(count);
				add_count(&mut self.failing_by_ip, &failure.sending_mta_ip, count);
				add_count(&mut self.failing_by_result, &failure.result_type, count);
			}
		}
	}
}

fn is_dmarc_failing(row: &crate::reports::dmarc::Row) -> bool {
	matches!(row.disposition.as_str(), "quarantine" | "reject")
		|| (row.dkim == "fail" && row.spf == "fail")
}

/// Add `count` to the total kept for `key`, stopping at `u64::MAX`.
fn add_count(counts: &mut HashMap<String, u64>, key: &str, count: u64) {
	let total = counts.entry(key.to_string()).or_insert(0);
	*total = total.saturating_add(count);
}

/// Walk the bucket and aggregate every JSONL line under the matching day
/// directories. Lines that fail to deserialize are counted but skipped.
fn read_aggregates(
	data_dir: &Path,
	bucket: &Path,
	today: u32,
	days: u32,
) -> std::io::Result<Vec<Aggregate>> {
	let mut out: Vec<Aggregate> = Vec::new();
	let Ok(entries) = crate::util::fs_walk::rooted::read_dir(data_dir, bucket) else {
		return Ok(out);
	};
	for day_entry in entries.flatten() {
		if !day_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
			continue;
		}
		let day = match day_entry.file_name().into_string() {
			Ok(s) if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) => s,
			_ => continue,
		};
		if outside_window(today, &day, days) {
			continue;
		}
		for org_entry in crate::util::fs_walk::rooted::read_dir(data_dir, day_entry.path())
			.into_iter()
			.flatten()
			.flatten()
		{
			if !org_entry.file_type().is_ok_and(|kind| kind.is_file()) {
				continue;
			}
			let path = org_entry.path();
			if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
				continue;
			}
			let text = match crate::util::fs_walk::rooted::read_to_string(data_dir, &path) {
				Ok(s) => s,
				Err(_) => continue,
			};
			for line in text.lines() {
				if line.trim().is_empty() {
					continue;
				}
				// Try DMARC, then TLS-RPT. The path tells us which one
				// the bucket stores (each bucket is one kind), so we
				// dispatch based on the bucket name.
				if bucket.ends_with("dmarc")
					&& let Ok(report) =
						serde_json::from_str::<crate::reports::dmarc::DmarcReport>(line)
				{
					let domain = report.policy_published.domain.clone();
					let slot = aggregate_for(&mut out, &domain);
					slot.add_dmarc(&report);
				} else if bucket.ends_with("tlsrpt")
					&& let Ok(report) =
						serde_json::from_str::<crate::reports::tlsrpt::TlsReport>(line)
				{
					let domain = report
						.policies
						.first()
						.map(|p| p.policy_domain.clone())
						.unwrap_or_default();
					let slot = aggregate_for(&mut out, &domain);
					slot.add_tlsrpt(&report);
				}
			}
		}
	}
	Ok(out)
}

fn aggregate_for<'a>(list: &'a mut Vec<Aggregate>, domain: &str) -> &'a mut Aggregate {
	let pos = list.iter().position(|a| a.domain == domain);
	if let Some(pos) = pos {
		return &mut list[pos];
	}
	list.push(Aggregate {
		domain: domain.to_string(),
		..Default::default()
	});
	let len = list.len();
	&mut list[len - 1]
}

fn write_aggregate(
	out: &mut impl std::io::Write,
	kind: Kind,
	agg: &Aggregate,
) -> std::io::Result<()> {
	let reporters = if agg.reporters.is_empty() {
		"(none)".to_string()
	} else {
		agg.reporters
			.iter()
			.map(|reporter| super::term::sanitize(reporter))
			.collect::<Vec<_>>()
			.join(", ")
	};
	writeln!(out, "  domain {}", super::term::sanitize(&agg.domain))?;
	writeln!(out, "    reporters: {reporters}")?;
	writeln!(out, "    total rows: {}", agg.total_rows)?;
	if matches!(kind, Kind::Dmarc) && !agg.failing_by_ip.is_empty() {
		writeln!(out, "    failing rows by source_ip:")?;
		for (ip, count) in top_n(&agg.failing_by_ip) {
			writeln!(out, "      {count:>8}  {}", super::term::sanitize(&ip))?;
		}
	}
	if matches!(kind, Kind::TlsRpt) {
		if !agg.failing_by_result.is_empty() {
			writeln!(out, "    failing sessions by result_type:")?;
			for (rt, count) in top_n(&agg.failing_by_result) {
				writeln!(out, "      {count:>8}  {}", super::term::sanitize(&rt))?;
			}
		}
		if !agg.failing_by_ip.is_empty() {
			writeln!(out, "    failing sessions by sending_mta_ip:")?;
			for (ip, count) in top_n(&agg.failing_by_ip) {
				writeln!(out, "      {count:>8}  {}", super::term::sanitize(&ip))?;
			}
		}
	}
	Ok(())
}

/// Top-N entries of a count map, sorted by descending count and then by
/// key for deterministic output. Returns the first [`TOP_N`] entries.
fn top_n(counts: &HashMap<String, u64>) -> Vec<(String, u64)> {
	let mut v: Vec<(&String, &u64)> = counts.iter().collect();
	v.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
	v.into_iter()
		.take(TOP_N)
		.map(|(k, v)| (k.clone(), *v))
		.collect()
}

/// Whether the day directory `day` (`YYYYMMDD`) lies more than `days` calendar
/// days before `today`, which is `YYYYMMDD` as a number. The days are counted
/// on the calendar, so the window reaches back across month and year ends.
fn outside_window(today: u32, day: &str, days: u32) -> bool {
	day_diff(&format!("{today:08}"), day) > i64::from(days)
}

fn today_unix_days() -> u32 {
	let ts = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0);
	// unix_to_day returns YYYYMMDD; convert that to a comparable integer
	// by stripping the separators (there are none) and treating as a base-10
	// number. That keeps the comparison simple: 20240110 > 20240101.
	let s = unix_to_day(ts);
	s.parse().unwrap_or(0)
}

#[cfg(test)]
mod tests;

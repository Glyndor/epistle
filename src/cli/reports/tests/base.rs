//! Tests for `mail reports`.

use super::*;
use crate::reports::dmarc::{DateRange, DmarcReport, PolicyPublished, Row};
use crate::reports::tlsrpt::{DateRange as TlsDateRange, Policy, Summary, TlsReport};
use std::io::Write;

fn dmarc_row(source_ip: &str, count: u64, dkim: &str, spf: &str, disp: &str) -> Row {
	Row {
		source_ip: source_ip.into(),
		count,
		disposition: disp.into(),
		dkim: dkim.into(),
		spf: spf.into(),
		header_from: "example.org".into(),
	}
}

fn google_report() -> DmarcReport {
	DmarcReport {
		org_name: "google.com".into(),
		email: Some("noreply@google.com".into()),
		report_id: "rid-1".into(),
		date_range: DateRange {
			begin: 1704067200,
			end: 1704153600,
		},
		policy_published: PolicyPublished {
			domain: "example.org".into(),
			p: "reject".into(),
			sp: Some("reject".into()),
			pct: 100,
		},
		records: vec![
			dmarc_row("209.85.220.41", 5, "pass", "pass", "none"),
			dmarc_row("203.0.113.7", 3, "fail", "fail", "reject"),
		],
		truncated: false,
	}
}

fn tlsrpt_report() -> TlsReport {
	TlsReport {
		organization_name: "google.com".into(),
		date_range: TlsDateRange {
			start_datetime: "2024-01-01T00:00:00Z".into(),
			end_datetime: "2024-01-02T00:00:00Z".into(),
		},
		contact_info: None,
		report_id: "rid-2".into(),
		policies: vec![Policy {
			policy_type: "sts".into(),
			policy_domain: "example.org".into(),
			summary: Summary {
				total_successful_session_count: 8,
				total_failure_session_count: 2,
			},
			failure_details: vec![crate::reports::tlsrpt::Failure {
				result_type: "starttls-not-supported".into(),
				sending_mta_ip: "192.0.2.10".into(),
				receiving_mx_hostname: "mx.example.org".into(),
				failed_session_count: 2,
			}],
		}],
		truncated: false,
	}
}

/// Build a tempdir, write one DMARC and one TLS-RPT report for today, and
/// return the path plus the captured stdout.
fn fixture_with_reports() -> (tempfile::TempDir, String) {
	let dir = tempfile::tempdir().expect("tempdir");
	let today = crate::dmarc::aggregate::unix_to_day(
		std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.unwrap()
			.as_secs(),
	);
	let dmarc_dir = dir.path().join("reports").join("dmarc").join(&today);
	std::fs::create_dir_all(&dmarc_dir).expect("mkdir");
	let line = serde_json::to_string(&google_report()).expect("ser");
	let path = dmarc_dir.join("google.com.jsonl");
	std::fs::write(&path, format!("{line}\n")).expect("write");

	let tlsrpt_dir = dir.path().join("reports").join("tlsrpt").join(&today);
	std::fs::create_dir_all(&tlsrpt_dir).expect("mkdir");
	let line = serde_json::to_string(&tlsrpt_report()).expect("ser");
	let path = tlsrpt_dir.join("google.com.jsonl");
	std::fs::write(&path, format!("{line}\n")).expect("write");

	let mut out = Vec::new();
	let cfg = load_test_config(dir.path());
	let _ = run(&cfg, DEFAULT_DAYS, false, &mut out);
	(dir, String::from_utf8(out).expect("utf8"))
}

fn load_test_config(data_dir: &std::path::Path) -> crate::config::Config {
	let mut file = tempfile::NamedTempFile::new().expect("temp config");
	write!(
		file,
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n",
		data_dir
	)
	.expect("write config");
	crate::config::Config::load(file.path()).expect("valid config")
}

/// Top failing source_ips appear in the output, sorted by descending count.
#[test]
fn reports_summarises_failing_rows_by_source_ip() {
	let (_dir, output) = fixture_with_reports();
	assert!(output.contains("DMARC aggregate reports"), "{output}");
	assert!(output.contains("TLS-RPT reports"), "{output}");
	// Failing DMARC source IP (3 failed rows) appears.
	assert!(output.contains("203.0.113.7"), "{output}");
	// The passing IP does not appear in the failing list.
	assert!(!output.contains("209.85.220.41"), "{output}");
	// TLS-RPT failing mta_ip appears.
	assert!(output.contains("192.0.2.10"), "{output}");
	// The policy domain is reported.
	assert!(output.contains("example.org"), "{output}");
}

/// A report older than the requested window is excluded.
#[test]
fn older_than_the_window_is_skipped() {
	let dir = tempfile::tempdir().expect("tempdir");
	let old_day = "20200101";
	let dmarc_dir = dir.path().join("reports").join("dmarc").join(old_day);
	std::fs::create_dir_all(&dmarc_dir).expect("mkdir");
	let line = serde_json::to_string(&google_report()).expect("ser");
	std::fs::write(dmarc_dir.join("google.com.jsonl"), format!("{line}\n")).expect("write");

	let mut out = Vec::new();
	let cfg = load_test_config(dir.path());
	let _ = run(&cfg, DEFAULT_DAYS, false, &mut out);
	let output = String::from_utf8(out).expect("utf8");
	assert!(
		!output.contains("203.0.113.7"),
		"old report must be excluded: {output}"
	);
	// Header still prints so the operator sees the bucket exists.
	assert!(output.contains("DMARC aggregate reports"), "{output}");
	// Empty domain list.
	assert!(output.contains("(no reports yet)"), "{output}");
}

/// When no reports directory exists at all, the command exits success and
/// still prints a header per kind.
#[test]
fn no_reports_directory_yet_is_empty_summary() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut out = Vec::new();
	let cfg = load_test_config(dir.path());
	let code = run(&cfg, DEFAULT_DAYS, false, &mut out);
	assert_eq!(code, ExitCode::SUCCESS);
	let output = String::from_utf8(out).expect("utf8");
	assert!(output.contains("DMARC aggregate reports"), "{output}");
	assert!(output.contains("TLS-RPT reports"), "{output}");
}

#[test]
fn top_n_sorts_by_descending_count() {
	let mut m = HashMap::new();
	m.insert("a".into(), 5u64);
	m.insert("b".into(), 10u64);
	m.insert("c".into(), 3u64);
	let v = top_n(&m);
	assert_eq!(v[0].0, "b");
	assert_eq!(v[1].0, "a");
	assert_eq!(v[2].0, "c");
}

#[test]
fn failing_count_filters_passing_dmarc_rows() {
	let agg = Aggregate {
		domain: "example.org".into(),
		reporters: ["google.com".into()].into_iter().collect(),
		total_rows: 0,
		failing_by_ip: HashMap::new(),
		failing_by_result: HashMap::new(),
	};
	let mut agg = agg;
	let mut report = google_report();
	agg.add_dmarc(&report);
	assert_eq!(agg.total_rows, 8);
	assert_eq!(agg.failing_by_ip.len(), 1);
	assert_eq!(agg.failing_by_ip.get("203.0.113.7"), Some(&3));

	// An all-pass row contributes zero to failing_by_ip.
	report.records = vec![dmarc_row("198.51.100.1", 4, "pass", "pass", "none")];
	agg.add_dmarc(&report);
	assert_eq!(agg.total_rows, 12);
	assert_eq!(agg.failing_by_ip.len(), 1);
}

#[test]
fn failing_count_aggregates_tlsrpt_sessions() {
	let mut agg = Aggregate::default();
	agg.add_tlsrpt(&tlsrpt_report());
	assert_eq!(agg.domain, "example.org");
	assert_eq!(agg.failing_by_ip.get("192.0.2.10"), Some(&2));
	assert_eq!(
		agg.failing_by_result.get("starttls-not-supported"),
		Some(&2)
	);
}

/// `--json` carries what the text summary shows: the reporters, the row
/// totals and the failing sources, per policy domain and per kind.
#[test]
fn json_summary_carries_the_totals_and_the_failing_sources() {
	let (dir, _) = fixture_with_reports();
	let mut out = Vec::new();
	let code = run(&load_test_config(dir.path()), DEFAULT_DAYS, true, &mut out);
	assert_eq!(code, ExitCode::SUCCESS);
	let printed: serde_json::Value = serde_json::from_slice(&out).expect("one json document");
	assert_eq!(
		printed,
		serde_json::json!({
			"dmarc": {"ingested": 1, "domains": [{
				"domain": "example.org", "reporters": ["google.com"], "total_rows": 8,
				"failing_by_ip": [{"key": "203.0.113.7", "count": 3}],
				"failing_by_result": [],
			}]},
			"tlsrpt": {"ingested": 1, "domains": [{
				"domain": "example.org", "reporters": ["google.com"], "total_rows": 2,
				"failing_by_ip": [{"key": "192.0.2.10", "count": 2}],
				"failing_by_result": [{"key": "starttls-not-supported", "count": 2}],
			}]},
		})
	);
}

/// Store `report` as the one JSONL line of its org under `day` in the DMARC
/// bucket of `data_dir`.
fn write_dmarc_report(data_dir: &std::path::Path, day: &str, report: &DmarcReport) {
	let dir = data_dir.join("reports").join("dmarc").join(day);
	std::fs::create_dir_all(&dir).expect("mkdir");
	let line = serde_json::to_string(report).expect("ser");
	std::fs::write(dir.join("google.com.jsonl"), format!("{line}\n")).expect("write");
}

/// The window counts calendar days, so a report from the last day of the
/// previous month or year is inside it.
#[test]
fn the_window_reaches_back_across_month_and_year_ends() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_dmarc_report(dir.path(), "20261130", &google_report());
	let (total, aggregates) = summarise(dir.path(), Kind::Dmarc, 20261201, 7).expect("summary");
	assert_eq!((total, aggregates.len()), (1, 1));
	let dir = tempfile::tempdir().expect("tempdir");
	write_dmarc_report(dir.path(), "20261229", &google_report());
	let (total, _) = summarise(dir.path(), Kind::Dmarc, 20270102, 7).expect("summary");
	assert_eq!(total, 1);
}

/// Within a month the window still keeps the seventh day back and drops the
/// eighth.
#[test]
fn the_window_keeps_seven_days_and_drops_the_eighth() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_dmarc_report(dir.path(), "20261203", &google_report());
	write_dmarc_report(dir.path(), "20261202", &google_report());
	let (total, aggregates) = summarise(dir.path(), Kind::Dmarc, 20261210, 7).expect("summary");
	assert_eq!(total, 1);
	assert_eq!(aggregates.len(), 1);
}

/// The text summary escapes the bidirectional and invisible characters a
/// sender wrote into a report, so they cannot reorder what the operator reads.
#[test]
fn the_text_summary_escapes_format_characters_from_the_report() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut report = google_report();
	report.org_name = "google\u{202E}.com".into();
	report.records = vec![dmarc_row(
		"203.0.113.7\u{200B}",
		3,
		"fail",
		"fail",
		"reject",
	)];
	write_dmarc_report(dir.path(), &today_unix_days().to_string(), &report);
	let mut out = Vec::new();
	let _ = run(&load_test_config(dir.path()), DEFAULT_DAYS, false, &mut out);
	let output = String::from_utf8(out).expect("utf8");
	assert!(!output.contains('\u{202E}'), "{output}");
	assert!(!output.contains('\u{200B}'), "{output}");
	assert!(output.contains("google\\u{202e}.com"), "{output}");
	assert!(output.contains("203.0.113.7\\u{200b}"), "{output}");
}

/// Totals in the summary stop at `u64::MAX` for both kinds instead of
/// wrapping to a small number.
#[test]
fn the_summary_totals_saturate_for_both_kinds() {
	let mut report = google_report();
	report.records = vec![
		dmarc_row("203.0.113.7", u64::MAX, "fail", "fail", "reject"),
		dmarc_row("203.0.113.7", 5, "fail", "fail", "reject"),
	];
	let mut agg = Aggregate::default();
	agg.add_dmarc(&report);
	assert_eq!(agg.total_rows, u64::MAX);
	assert_eq!(agg.failing_by_ip.get("203.0.113.7"), Some(&u64::MAX));

	let mut tls = tlsrpt_report();
	let failure = tls.policies[0].failure_details[0].clone();
	tls.policies[0].failure_details = vec![
		crate::reports::tlsrpt::Failure {
			failed_session_count: u64::MAX,
			..failure.clone()
		},
		crate::reports::tlsrpt::Failure {
			failed_session_count: 5,
			..failure
		},
	];
	let mut agg = Aggregate::default();
	agg.add_tlsrpt(&tls);
	assert_eq!(agg.total_rows, u64::MAX);
	assert_eq!(agg.failing_by_ip.get("192.0.2.10"), Some(&u64::MAX));
	assert_eq!(
		agg.failing_by_result.get("starttls-not-supported"),
		Some(&u64::MAX)
	);
}

/// The aggregate text escapes a bidirectional character in the domain and in
/// a TLS-RPT result type: the summary line and the failing-session line show
/// the escaped form and never the raw character.
#[test]
fn a_domain_and_a_result_type_are_escaped_in_the_aggregate_text() {
	let mut agg = Aggregate {
		domain: "google\u{202E}.com".into(),
		total_rows: 1,
		..Default::default()
	};
	agg.failing_by_result
		.insert("starttls-not-supported\u{202E}".into(), 2);
	let mut out = Vec::new();
	write_aggregate(&mut out, Kind::TlsRpt, &agg).expect("write");
	let text = String::from_utf8(out).expect("utf8");
	assert!(!text.contains('\u{202E}'), "{text}");
	assert!(text.contains("  domain google\\u{202e}.com"), "{text}");
	assert!(text.contains("starttls-not-supported\\u{202e}"), "{text}");
}

/// A day directory whose name is not a calendar date is kept when it comes
/// after today, as it always was: `20261332` is a day after `20261225`.
#[test]
fn a_day_after_today_is_kept_even_when_its_name_is_not_a_date() {
	assert!(!outside_window(20261225, "20261332", 7));
	assert!(outside_window(20261225, "20261201", 7));
}

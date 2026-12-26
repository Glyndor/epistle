//! Tests for the report-ingest hook into `LocalDelivery`.

use super::*;
use crate::directory_store::DirectoryHandle;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::MessageSink;
use crate::storage::LocalDelivery;
use base64::Engine;

/// The messages (`.eml` files) in a mailbox's `new/` directory, which also
/// holds their sidecars.
fn messages(new_dir: &std::path::Path) -> usize {
	std::fs::read_dir(new_dir)
		.map(|entries| {
			entries
				.flatten()
				.filter(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
				.count()
		})
		.unwrap_or(0)
}

fn directory() -> DirectoryHandle {
	DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			(
				"postmaster@example.org".to_string(),
				"postmaster".to_string(),
			),
			("tlsrpt@example.org".to_string(), "tlsrpt".to_string()),
		],
	))
}

fn message(recipients: &[&str], data: &[u8]) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "sender@elsewhere.example".into(),
		recipients: recipients.iter().map(|r| r.to_string()).collect(),
		data: data.to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

/// Build a minimal valid DMARC aggregate gzip report whose body, once
/// decompressed and parsed, yields one record from a single org.
fn dmarc_report_bytes() -> Vec<u8> {
	use flate2::write::GzEncoder;
	use std::io::Write;
	let xml = br#"<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <report_id>rid</report_id>
    <date_range><begin>0</begin><end>1</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.org</domain>
    <p>reject</p>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>203.0.113.7</source_ip>
      <count>2</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.org</header_from>
    </identifiers>
  </record>
</feedback>
"#;
	let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
	enc.write_all(xml).expect("write");
	enc.finish().expect("finish")
}

fn build_message(boundary: &str, parts: &[(String, String, String)]) -> Vec<u8> {
	let mut out = String::new();
	out.push_str("MIME-Version: 1.0\r\n");
	out.push_str(&format!(
		"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n"
	));
	out.push_str("\r\n");
	for (ct, cte, body) in parts {
		out.push_str(&format!("--{boundary}\r\n"));
		out.push_str(&format!("Content-Type: {ct}\r\n"));
		out.push_str(&format!("Content-Transfer-Encoding: {cte}\r\n"));
		out.push_str("\r\n");
		out.push_str(body);
		out.push_str("\r\n");
	}
	out.push_str(&format!("--{boundary}--\r\n"));
	out.into_bytes()
}

fn b64(bytes: &[u8]) -> String {
	base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A report addressed to `postmaster@<domain>` is ingested and still lands
/// in the named account's mailbox.
#[test]
fn a_report_to_postmaster_is_ingested_and_still_delivered() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_metrics(metrics.clone());
	let payload = build_message(
		"BOUND",
		&[(
			"application/gzip".into(),
			"base64".into(),
			b64(&dmarc_report_bytes()),
		)],
	);
	delivery
		.deliver(message(&["postmaster@example.org"], &payload))
		.expect("deliver");
	// Mailbox still has the report copy (the operator can read raw).
	let new_dir = dir.path().join("accounts").join("postmaster").join("new");
	assert_eq!(messages(&new_dir), 1);
	// JSONL report lands under reports/dmarc/{YYYYMMDD}/.
	let reports_root = dir.path().join("reports").join("dmarc");
	let mut found = false;
	for entry in std::fs::read_dir(&reports_root)
		.expect("reports root")
		.flatten()
	{
		let day_dir = entry.path();
		if day_dir.is_dir() {
			let jsonl = day_dir.join("google.com.jsonl");
			if jsonl.exists() {
				found = true;
				break;
			}
		}
	}
	assert!(found, "no DMARC JSONL persisted under {reports_root:?}");
	// Counter bumped once.
	let snap = metrics.snapshot();
	assert_eq!(snap.get("dmarc_reports_ingested"), Some(&1));
}

/// A recipient that is neither `postmaster@` nor `tlsrpt@` is untouched.
#[test]
fn a_report_to_an_ordinary_account_is_not_ingested() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_metrics(metrics.clone());
	let payload = build_message(
		"BOUND",
		&[(
			"application/gzip".into(),
			"base64".into(),
			b64(&dmarc_report_bytes()),
		)],
	);
	delivery
		.deliver(message(&["alice@example.org"], &payload))
		.expect("deliver");
	let reports_root = dir.path().join("reports").join("dmarc");
	assert!(!reports_root.exists(), "reports root must not appear");
	let snap = metrics.snapshot();
	assert_eq!(snap.get("dmarc_reports_ingested").copied().unwrap_or(0), 0);
}

/// An oversized report is dropped, the mailbox copy still lands, and
/// `reports_dropped` is bumped.
#[test]
fn an_oversized_report_is_dropped_and_counted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_metrics(metrics.clone());
	// 25 MiB of zeros; compressed this fits in well under MAX_COMPRESSED,
	// so the bomb trips on the way out, the way `decompress` is designed.
	let big = vec![0u8; 25 * 1024 * 1024];
	let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
	use std::io::Write;
	enc.write_all(&big).expect("write");
	let gz = enc.finish().expect("finish");
	assert!(gz.len() < 64 * 1024, "{}", gz.len());
	let payload = build_message(
		"BOUND",
		&[("application/gzip".into(), "base64".into(), b64(&gz))],
	);
	delivery
		.deliver(message(&["postmaster@example.org"], &payload))
		.expect("deliver");
	let new_dir = dir.path().join("accounts").join("postmaster").join("new");
	assert_eq!(
		messages(&new_dir),
		1,
		"mailbox still receives the oversized report"
	);
	let snap = metrics.snapshot();
	assert_eq!(snap.get("reports_dropped"), Some(&1));
}

/// `is_report_target` only fires for `postmaster@` or `tlsrpt@` against a
/// domain the directory serves. Other locals and unserved domains are no-ops.
#[test]
fn only_postmaster_and_tlsrpt_of_a_served_domain_are_report_targets() {
	let domains = vec!["example.org".to_string()];
	assert!(is_report_target("postmaster", "example.org", &domains));
	assert!(is_report_target("tlsrpt", "example.org", &domains));
	assert!(!is_report_target("alice", "example.org", &domains));
	assert!(!is_report_target("postmaster", "other.example", &domains));
	assert!(!is_report_target("postmaster", "example.com", &domains));
}

#[test]
fn tlsrpt_address_ingests_a_tlsrpt_report() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_metrics(metrics.clone());
	let json = br#"{"organization-name":"google.com","date-range":{"start-datetime":"2024-01-01T00:00:00Z","end-datetime":"2024-01-02T00:00:00Z"},"report-id":"rid","policies":[{"policy":{"policy-type":"sts","policy-domain":"example.org"},"summary":{"total-successful-session-count":1,"total-failure-session-count":0}}]}"#;
	let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
	use std::io::Write;
	enc.write_all(json).expect("write");
	let gz = enc.finish().expect("finish");
	let payload = build_message(
		"BOUND",
		&[("application/tlsrpt+gzip".into(), "base64".into(), b64(&gz))],
	);
	let mut verified = message(&["tlsrpt@example.org"], &payload);
	// The SMTP verifier supplies authorization separately from the raw headers.
	verified.tlsrpt_verified = true;
	delivery.deliver(verified).expect("deliver");
	let snap = metrics.snapshot();
	assert_eq!(snap.get("tlsrpt_reports_ingested"), Some(&1));
	let root = dir.path().join("reports/tlsrpt");
	let day = std::fs::read_dir(root)
		.expect("report days")
		.next()
		.expect("day")
		.expect("entry");
	let line = std::fs::read_to_string(day.path().join("google.com.jsonl")).expect("stored report");
	let report: crate::reports::tlsrpt::TlsReport =
		serde_json::from_str(line.trim()).expect("stored JSON");
	assert_eq!(report.policies.len(), 1);
	assert_eq!(report.policies[0].policy_type, "sts");
	assert_eq!(report.policies[0].policy_domain, "example.org");
	assert_eq!(report.policies[0].summary.total_successful_session_count, 1);
}

/// With no metrics attached, the report still has to land as a JSONL
/// line: the operator's local copy is the fallback that makes the
/// unauthenticated-input story survivable.
#[test]
fn a_report_still_persists_when_metrics_is_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	// No `.with_metrics(...)` call: `self.metrics` stays `None`.
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let payload = build_message(
		"BOUND",
		&[(
			"application/gzip".into(),
			"base64".into(),
			b64(&dmarc_report_bytes()),
		)],
	);
	delivery
		.deliver(message(&["postmaster@example.org"], &payload))
		.expect("deliver");
	let reports_root = dir.path().join("reports").join("dmarc");
	let mut found = false;
	for entry in std::fs::read_dir(&reports_root)
		.expect("reports root")
		.flatten()
	{
		let day_dir = entry.path();
		if day_dir.is_dir() && day_dir.join("google.com.jsonl").exists() {
			found = true;
			break;
		}
	}
	assert!(found, "no DMARC JSONL persisted under {reports_root:?}");
}

#[test]
fn unsigned_tlsrpt_still_reaches_mailbox_without_ingest() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_metrics(metrics.clone());
	let payload = b"Content-Type: application/tlsrpt+json\r\n\r\n{\"organization-name\":\"org\",\"date-range\":{\"start-datetime\":\"0\",\"end-datetime\":\"1\"},\"report-id\":\"r\",\"policies\":[]}";
	delivery
		.deliver(message(&["tlsrpt@example.org"], payload))
		.expect("mailbox delivery");
	let copies = messages(&dir.path().join("accounts/tlsrpt/new"));
	let snapshot = metrics.snapshot();
	assert_eq!(
		(
			copies,
			snapshot.get("reports_dropped").copied().unwrap_or(0),
			snapshot
				.get("tlsrpt_reports_ingested")
				.copied()
				.unwrap_or(0),
			dir.path().join("reports/tlsrpt").exists()
		),
		(1, 1, 0, false),
		"unsigned TLS-RPT must reach the mailbox once without ingest or persistence"
	);
}

/// A report the server sends itself goes to `postmaster@<its hostname>`, which
/// is no hosted domain: it is delivered and read all the same.
#[test]
fn a_report_to_postmaster_at_the_server_name_is_ingested_and_delivered() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[(
				"postmaster@example.org".to_string(),
				"postmaster".to_string(),
			)],
		)
		.with_server_name("mail.example.org"),
	);
	let delivery = LocalDelivery::new(dir.path(), directory)
		.expect("delivery")
		.with_metrics(metrics.clone());
	let payload = build_message(
		"BOUND",
		&[(
			"application/gzip".into(),
			"base64".into(),
			b64(&dmarc_report_bytes()),
		)],
	);
	delivery
		.deliver(message(&["postmaster@mail.example.org"], &payload))
		.expect("deliver");
	let new_dir = dir.path().join("accounts").join("postmaster").join("new");
	assert_eq!(messages(&new_dir), 1);
	assert_eq!(metrics.snapshot().get("dmarc_reports_ingested"), Some(&1));
}

/// One message to both report mailboxes is read once.
#[test]
fn a_message_to_both_report_mailboxes_is_ingested_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let metrics = std::sync::Arc::new(crate::metrics::Metrics::new());
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_metrics(metrics.clone());
	let payload = build_message(
		"BOUND",
		&[(
			"application/gzip".into(),
			"base64".into(),
			b64(&dmarc_report_bytes()),
		)],
	);
	delivery
		.deliver(message(
			&["postmaster@example.org", "tlsrpt@example.org"],
			&payload,
		))
		.expect("deliver");
	assert_eq!(metrics.snapshot().get("dmarc_reports_ingested"), Some(&1));
}

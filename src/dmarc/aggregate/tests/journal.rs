//! The day's journal file is kept while none of its reports is queued, and
//! removed once one is. Each record is written as one whole line, also after
//! an earlier write was cut short, even when deliveries run in parallel.

use super::base::{FakeDns, build_sender, dns_with_dmarc, sample_record};
use super::*;
use crate::dmarc::aggregate::flush::retire;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MemorySink, MessageSink, SinkError};

/// A sink that refuses every message, as a full disk or a stopped queue does.
struct Refusing;

impl MessageSink for Refusing {
	fn deliver(&self, _: AcceptedMessage) -> Result<(), SinkError> {
		Err(SinkError::Unavailable("the queue is full".to_string()))
	}
}

fn journal_path(dir: &std::path::Path) -> std::path::PathBuf {
	dir.join("dmarc-reports")
		.join("20240101")
		.join("example.org.jsonl")
}

#[tokio::test]
async fn a_report_the_sink_refuses_keeps_the_journal_for_the_next_pass() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));

	let dns = dns_with_dmarc("example.org", "reject");
	let sender = build_sender(dir.path(), &dns, &Refusing);
	flush_pending(&sender, "20240102").await;

	assert!(
		journal_path(dir.path()).exists(),
		"kept until a report is queued"
	);
}

#[tokio::test]
async fn a_temporary_authorisation_failure_keeps_the_journal_for_the_next_pass() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));

	let mut dns = FakeDns::default();
	dns.txt.insert(
		"_dmarc.example.org".to_string(),
		vec!["v=DMARC1; p=reject; rua=mailto:dmarc@other.example".to_string()],
	);
	dns.fail_names
		.push("example.org._report._dmarc.other.example".to_string());
	let sink = MemorySink::new();
	let sender = build_sender(dir.path(), &dns, &sink);
	flush_pending(&sender, "20240102").await;

	assert!(sink.messages().is_empty());
	assert!(
		journal_path(dir.path()).exists(),
		"kept until the lookup succeeds"
	);
}

#[test]
fn concurrent_deliveries_keep_every_record_on_its_own_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = sample_record("example.org");
	std::thread::scope(|scope| {
		for _ in 0..16 {
			scope.spawn(|| {
				for _ in 0..500 {
					record_delivery(dir.path(), "20240101", &record);
				}
			});
		}
	});

	let text = std::fs::read_to_string(journal_path(dir.path())).expect("journal");
	let lines: Vec<&str> = text.lines().collect();
	assert_eq!(lines.len(), 16 * 500);
	assert!(
		lines
			.iter()
			.all(|line| serde_json::from_str::<DeliveryRecord>(line).is_ok()),
		"every line is one record"
	);
}

#[test]
fn a_record_after_a_cut_short_line_starts_a_line_of_its_own() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = journal_path(dir.path());
	std::fs::create_dir_all(path.parent().expect("day directory")).expect("day directory");
	std::fs::write(&path, b"{\"timestamp\":17").expect("cut short line");

	record_delivery(dir.path(), "20240101", &sample_record("example.org"));

	assert_eq!(
		read_records(&path).len(),
		1,
		"the record after the cut line is read"
	);
}

#[tokio::test]
async fn a_report_queued_to_one_destination_is_not_queued_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));

	let mut dns = FakeDns::default();
	dns.txt.insert(
		"_dmarc.example.org".to_string(),
		vec![
			"v=DMARC1; p=reject; rua=mailto:dmarc@example.org,mailto:dmarc@other.example"
				.to_string(),
		],
	);
	dns.fail_names
		.push("example.org._report._dmarc.other.example".to_string());
	let sink = MemorySink::new();
	let sender = build_sender(dir.path(), &dns, &sink);
	flush_pending(&sender, "20240102").await;
	flush_pending(&sender, "20240102").await;

	assert_eq!(sink.messages().len(), 1, "one report, not one per pass");
	assert!(
		journal_path(dir.path()).exists(),
		"kept while the other destination is pending"
	);
}

#[tokio::test]
async fn a_journal_waits_for_every_destination_before_it_is_removed() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));
	let rua = "v=DMARC1; p=reject; rua=mailto:dmarc@example.org,mailto:dmarc@other.example";

	let mut failing = FakeDns::default();
	failing
		.txt
		.insert("_dmarc.example.org".to_string(), vec![rua.to_string()]);
	failing
		.fail_names
		.push("example.org._report._dmarc.other.example".to_string());
	let sink = MemorySink::new();
	flush_pending(&build_sender(dir.path(), &failing, &sink), "20240102").await;
	assert_eq!(sink.messages().len(), 1);
	assert!(journal_path(dir.path()).exists());

	let mut authorised = FakeDns::default();
	authorised
		.txt
		.insert("_dmarc.example.org".to_string(), vec![rua.to_string()]);
	authorised.txt.insert(
		"example.org._report._dmarc.other.example".to_string(),
		vec!["v=DMARC1".to_string()],
	);
	flush_pending(&build_sender(dir.path(), &authorised, &sink), "20240102").await;

	let to: Vec<String> = sink
		.messages()
		.iter()
		.map(|message| message.recipients[0].clone())
		.collect();
	assert_eq!(to, ["dmarc@example.org", "dmarc@other.example"]);
	assert!(
		!journal_path(dir.path()).exists(),
		"removed once all are served"
	);
	assert!(!journal_path(dir.path()).with_extension("served").exists());
}

#[test]
fn a_record_appended_after_the_read_survives_the_retirement() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));
	let path = journal_path(dir.path());
	let read_len = std::fs::metadata(&path).expect("journal").len();
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));

	retire(&path, read_len, None);
	assert_eq!(read_records(&path).len(), 1, "the later record is kept");

	let read_len = std::fs::metadata(&path).expect("journal").len();
	retire(&path, read_len, None);
	assert!(!path.exists(), "removed when nothing was appended");
}

#[test]
fn deliveries_for_different_domains_do_not_wait_for_each_other() {
	let dir = tempfile::tempdir().expect("tempdir");
	let held = journal_lock(&journal_path(dir.path()));
	let _guard = held.lock().expect("journal of example.org");
	let (done, finished) = std::sync::mpsc::channel();
	let root = dir.path().to_path_buf();
	std::thread::spawn(move || {
		record_delivery(&root, "20240101", &sample_record("other.example"));
		let _ = done.send(());
	});

	assert!(
		finished
			.recv_timeout(std::time::Duration::from_secs(10))
			.is_ok(),
		"a delivery for another domain completes while one journal is held"
	);
}

#[test]
fn a_full_day_directory_refuses_a_new_domain_until_a_file_goes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let day = dir.path().join("dmarc-reports").join("20240101");
	std::fs::create_dir_all(&day).expect("day directory");
	for index in 0..MAX_FILES_PER_DAY {
		std::fs::write(day.join(format!("filler{index}.jsonl")), b"").expect("filler file");
	}
	let entries = || std::fs::read_dir(&day).expect("day directory").count();

	record_delivery(dir.path(), "20240101", &sample_record("new.example"));
	assert_eq!(entries(), MAX_FILES_PER_DAY, "the new domain is refused");

	std::fs::remove_file(day.join("filler0.jsonl")).expect("remove a filler");
	record_delivery(dir.path(), "20240101", &sample_record("new.example"));
	assert_eq!(
		entries(),
		MAX_FILES_PER_DAY,
		"the freed place takes the domain"
	);
	let journal = record_path(&day, "new.example").expect("a host name");
	assert_eq!(read_records(&journal).len(), 1);
}

#[test]
fn held_day_directories_never_push_the_count_table_past_its_cap() {
	let dir = tempfile::tempdir().expect("tempdir");
	let held: Vec<_> = (0..DAYS_COUNTED)
		.map(|index| day_count(&dir.path().join(format!("held{index}"))))
		.collect();
	let extra = day_count(&dir.path().join("extra"));
	let table = DAY_COUNTS.lock().expect("day counts");
	assert!(table.len() <= DAYS_COUNTED, "{} days kept", table.len());
	drop(table);
	drop((held, extra));
}

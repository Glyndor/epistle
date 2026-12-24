//! The DMARC journal the aggregate reports are built from records the
//! policy the evaluated record published, not placeholders. A failing
//! message is handled as its From domain's policy says: quarantine files it
//! in Junk, reject refuses it, none accepts it untouched.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::dmarc::report::DeliveryRecord;
use crate::smtp::sink::MemorySink;

type DnsFuture<'a, T> =
	std::pin::Pin<Box<dyn Future<Output = Result<T, crate::spf::DnsFailure>> + Send + 'a>>;

/// SPF passes 192.0.2.7 for sender.example, which publishes
/// `p=quarantine; pct=30`; bank.example publishes `p=reject; sp=none;
/// pct=20`; quarantine.example, strict.example and monitor.example publish
/// `p=quarantine`, `p=reject` and `p=none` with no `pct`, so a failing
/// message from them is always subject to its policy; reject-outside.example,
/// quarantine-outside.example and quarantine-whole.example publish a `pct` of
/// 0, 0 and 100, so the sample decides which policy applies; every other name
/// is empty.
struct PolicyDns;

impl crate::spf::DnsLookup for PolicyDns {
	fn txt(&self, name: &str) -> DnsFuture<'_, Vec<String>> {
		let records = match name {
			"sender.example" => vec!["v=spf1 ip4:192.0.2.0/24 -all".to_string()],
			"_dmarc.sender.example" => vec!["v=DMARC1; p=quarantine; pct=30".to_string()],
			"_dmarc.bank.example" => vec!["v=DMARC1; p=reject; sp=none; pct=20".to_string()],
			"_dmarc.quarantine.example" => vec!["v=DMARC1; p=quarantine".to_string()],
			"_dmarc.strict.example" => vec!["v=DMARC1; p=reject".to_string()],
			"_dmarc.monitor.example" => vec!["v=DMARC1; p=none".to_string()],
			"_dmarc.reject-outside.example" => vec!["v=DMARC1; p=reject; pct=0".to_string()],
			"_dmarc.quarantine-outside.example" => {
				vec!["v=DMARC1; p=quarantine; pct=0".to_string()]
			}
			"_dmarc.quarantine-whole.example" => {
				vec!["v=DMARC1; p=quarantine; pct=100".to_string()]
			}
			_ => Vec::new(),
		};
		Box::pin(async move { Ok(records) })
	}

	fn addresses(&self, _name: &str) -> DnsFuture<'_, Vec<std::net::IpAddr>> {
		Box::pin(async { Ok(Vec::new()) })
	}

	fn mx(&self, _name: &str) -> DnsFuture<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// What one delivery left behind: the SMTP answer, the messages the sink
/// took, and the one journal record the aggregate reports are built from.
struct Delivery {
	output: String,
	messages: Vec<AcceptedMessage>,
	record: DeliveryRecord,
}

/// Deliver a message with `from` as its From field from eve@sender.example
/// to bob@example.org, journaling under `data_dir`.
async fn deliver(data_dir: &std::path::Path, from: &str, from_domain: &str) -> Delivery {
	let sink = Arc::new(MemorySink::new());
	let directory = DirectoryHandle::new(Directory::new(
		["example.org".to_string()],
		[("bob@example.org".to_string(), "bob".to_string())],
	));
	let server = Server::new("mail.example.org", sink.clone() as Arc<dyn MessageSink>)
		.with_directory(directory)
		.with_spf(Arc::new(PolicyDns))
		.with_report_dir(data_dir.to_path_buf());
	let (client, server_stream) = tokio::io::duplex(64 * 1024);
	let peer = Some("192.0.2.7".parse().expect("ip"));
	let task = tokio::spawn(async move { server.handle(server_stream, peer).await });
	let script = format!(
		"EHLO client.sender.example\r\nMAIL FROM:<eve@sender.example>\r\n\
		 RCPT TO:<bob@example.org>\r\nDATA\r\nFrom: {from}\r\nSubject: hi\r\n\r\nhello\r\n.\r\nQUIT\r\n"
	);
	let (mut read, mut write) = tokio::io::split(client);
	write.write_all(script.as_bytes()).await.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = Vec::new();
	read.read_to_end(&mut output).await.expect("read");
	task.await.expect("task").expect("server result");
	let output = String::from_utf8(output).expect("ascii");

	let days: Vec<_> = std::fs::read_dir(data_dir.join("dmarc-reports"))
		.expect("journal root")
		.flatten()
		.collect();
	assert_eq!(days.len(), 1, "one day directory");
	let file = days[0].path().join(format!("{from_domain}.jsonl"));
	let text = std::fs::read_to_string(&file).expect("journal file");
	let lines: Vec<&str> = text.lines().collect();
	assert_eq!(lines.len(), 1, "{text}");
	Delivery {
		output,
		messages: sink.messages(),
		record: serde_json::from_str(lines[0]).expect("journal line"),
	}
}

/// Deliver a message that the server accepts, and return its journal record.
async fn journal(data_dir: &std::path::Path, from: &str, from_domain: &str) -> DeliveryRecord {
	let delivery = deliver(data_dir, from, from_domain).await;
	assert!(delivery.output.contains("250 2.0.0"), "{}", delivery.output);
	delivery.record
}

#[tokio::test]
async fn the_journal_records_the_policy_of_the_from_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = journal(dir.path(), "eve@sender.example", "sender.example").await;
	assert_eq!(record.dmarc, "pass");
	assert_eq!(record.published_policy, "quarantine");
	assert_eq!(record.published_subdomain_policy, "quarantine");
	assert_eq!(record.pct, 30);
}

#[tokio::test]
async fn the_journal_records_both_policies_of_an_inherited_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = journal(dir.path(), "ceo@news.bank.example", "news.bank.example").await;
	// The organizational `sp=none` applied, so the message was accepted.
	assert_eq!(record.dmarc, "fail");
	assert_eq!(record.published_policy, "reject");
	assert_eq!(record.published_subdomain_policy, "none");
	assert_eq!(record.pct, 20);
}

#[tokio::test]
async fn without_a_record_nothing_is_journaled_as_published() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = journal(dir.path(), "eve@nowhere.example", "nowhere.example").await;
	assert_eq!(record.dmarc, "none");
	assert_eq!(record.published_policy, "");
	assert_eq!(record.published_subdomain_policy, "");
	assert_eq!(record.pct, 100);
}

#[tokio::test]
async fn a_failing_quarantine_policy_files_the_message_in_junk() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = deliver(dir.path(), "eve@quarantine.example", "quarantine.example").await;
	assert!(delivery.output.contains("250 2.0.0"), "{}", delivery.output);
	assert!(!delivery.output.contains("550"), "{}", delivery.output);
	assert_eq!(delivery.messages.len(), 1, "{}", delivery.output);
	assert_eq!(delivery.messages[0].mailbox.as_deref(), Some("Junk"));
	assert_eq!(delivery.record.dmarc, "fail");
	assert_eq!(delivery.record.disposition, "quarantine");
	assert_eq!(delivery.record.published_policy, "quarantine");
}

#[tokio::test]
async fn a_failing_reject_policy_refuses_the_message_and_journals_reject() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = deliver(dir.path(), "eve@strict.example", "strict.example").await;
	assert!(
		delivery.output.lines().any(|line| line.starts_with("550 ")),
		"{}",
		delivery.output
	);
	assert!(delivery.messages.is_empty(), "{}", delivery.output);
	assert_eq!(delivery.record.dmarc, "fail");
	assert_eq!(delivery.record.disposition, "reject");
	assert_eq!(delivery.record.published_policy, "reject");
}

#[tokio::test]
async fn a_failing_none_policy_accepts_the_message_without_a_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = deliver(dir.path(), "eve@monitor.example", "monitor.example").await;
	assert!(delivery.output.contains("250 2.0.0"), "{}", delivery.output);
	assert_eq!(delivery.messages.len(), 1, "{}", delivery.output);
	assert_eq!(delivery.messages[0].mailbox, None);
	assert_eq!(delivery.record.dmarc, "fail");
	assert_eq!(delivery.record.disposition, "none");
	assert_eq!(delivery.record.published_policy, "none");
}

#[tokio::test]
async fn a_reject_policy_outside_its_sample_is_quarantined() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = deliver(
		dir.path(),
		"eve@reject-outside.example",
		"reject-outside.example",
	)
	.await;
	// pct=0 leaves the message out of the sample, so the reject is not
	// applied and the next lower policy, quarantine, files it in Junk.
	assert!(delivery.output.contains("250 2.0.0"), "{}", delivery.output);
	assert_eq!(delivery.messages.len(), 1, "{}", delivery.output);
	assert_eq!(delivery.messages[0].mailbox.as_deref(), Some("Junk"));
	assert_eq!(delivery.record.dmarc, "fail");
	assert_eq!(delivery.record.published_policy, "reject");
	assert_eq!(delivery.record.pct, 0);
}

#[tokio::test]
async fn a_quarantine_policy_outside_its_sample_is_delivered_normally() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = deliver(
		dir.path(),
		"eve@quarantine-outside.example",
		"quarantine-outside.example",
	)
	.await;
	// pct=0 leaves the message out of the sample, so quarantine does not
	// apply and the message is accepted into the ordinary mailbox.
	assert!(delivery.output.contains("250 2.0.0"), "{}", delivery.output);
	assert_eq!(delivery.messages.len(), 1, "{}", delivery.output);
	assert_eq!(delivery.messages[0].mailbox, None);
	assert_eq!(delivery.record.dmarc, "fail");
	assert_eq!(delivery.record.published_policy, "quarantine");
	assert_eq!(delivery.record.pct, 0);
}

#[tokio::test]
async fn a_policy_with_the_whole_sample_is_applied() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = deliver(
		dir.path(),
		"eve@quarantine-whole.example",
		"quarantine-whole.example",
	)
	.await;
	// pct=100 puts every message in the sample, so quarantine files it in Junk.
	assert!(delivery.output.contains("250 2.0.0"), "{}", delivery.output);
	assert_eq!(delivery.messages.len(), 1, "{}", delivery.output);
	assert_eq!(delivery.messages[0].mailbox.as_deref(), Some("Junk"));
	assert_eq!(delivery.record.disposition, "quarantine");
	assert_eq!(delivery.record.pct, 100);
}

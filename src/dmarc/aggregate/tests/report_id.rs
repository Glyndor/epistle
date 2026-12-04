//! The identifier of an aggregate report names one emitted report: a v7
//! UUID that does not repeat the domain or the period, shared by every
//! destination of that report and different on the next emission.

use std::io::Read;

use base64::Engine;

use super::base::{build_sender, dns_with_dmarc, sample_record};
use super::*;
use crate::smtp::sink::MemorySink;

/// The report id the XML of a queued message carries.
fn xml_report_id(message: &[u8]) -> String {
	let text = std::str::from_utf8(message).expect("utf-8");
	let start = text
		.find("Content-Disposition: attachment")
		.and_then(|at| text[at..].find("\r\n\r\n").map(|end| at + end + 4))
		.expect("attachment part");
	let encoded: String = text[start..]
		.lines()
		.take_while(|line| !line.is_empty())
		.collect();
	let gzip = base64::engine::general_purpose::STANDARD
		.decode(encoded)
		.expect("base64");
	let mut xml = String::new();
	flate2::read::GzDecoder::new(gzip.as_slice())
		.read_to_string(&mut xml)
		.expect("gzip");
	let open = "<report_id>";
	let from = xml.find(open).expect("report_id element") + open.len();
	let len = xml[from..].find("</report_id>").expect("closing tag");
	xml[from..from + len].to_string()
}

/// The `Message-ID` of a queued message, without the angle brackets.
fn message_id(message: &[u8]) -> String {
	let text = String::from_utf8_lossy(message);
	let line = text
		.lines()
		.find(|line| line.starts_with("Message-ID: <"))
		.expect("Message-ID header");
	line["Message-ID: <".len()..]
		.strip_suffix('>')
		.expect("closing bracket")
		.to_string()
}

#[tokio::test]
async fn every_destination_of_one_report_shares_a_v7_uuid() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));
	let mut dns = dns_with_dmarc("example.org", "reject");
	dns.txt.insert(
		"_dmarc.example.org".to_string(),
		vec!["v=DMARC1; p=reject; rua=mailto:a@example.org,mailto:b@example.org".to_string()],
	);
	let sink = MemorySink::new();
	flush_pending(&build_sender(dir.path(), &dns, &sink), "20240102").await;

	let messages = sink.messages();
	assert_eq!(messages.len(), 2, "one message per mailto rua");
	let ids: Vec<String> = messages
		.iter()
		.map(|message| xml_report_id(&message.data))
		.collect();
	assert_eq!(ids[0], ids[1]);
	let uuid = uuid::Uuid::parse_str(&ids[0]).expect("the report id is a UUID");
	assert_eq!(uuid.get_version_num(), 7, "{}", ids[0]);
	for message in &messages {
		assert_eq!(
			message_id(&message.data),
			format!("{}@mail.reporter.example", ids[0])
		);
	}
}

#[tokio::test]
async fn the_same_period_reported_again_gets_another_report_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let dns = dns_with_dmarc("example.org", "reject");
	let sink = MemorySink::new();
	for _ in 0..2 {
		// The same day and domain again, as after a restore of the journal.
		record_delivery(dir.path(), "20240101", &sample_record("example.org"));
		flush_pending(&build_sender(dir.path(), &dns, &sink), "20240102").await;
	}
	let messages = sink.messages();
	assert_eq!(messages.len(), 2);
	assert_ne!(
		xml_report_id(&messages[0].data),
		xml_report_id(&messages[1].data)
	);
	assert_ne!(message_id(&messages[0].data), message_id(&messages[1].data));
}

//! The HELO name of a message reaches its trace fields only when it is a
//! host name or an address literal. For a null reverse path it is recorded
//! as `smtp.helo`, the property RFC 8601 names for it.

use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::tests_auth::directory_with_password;
use super::tests_inbound_headers::PLAIN;
use super::*;
use crate::dkim::test_support::KeyDns;
use crate::smtp::sink::MemorySink;
use crate::smtp::trace::header_values;

/// Delivers `PLAIN` after `EHLO helo` and `MAIL FROM:<reverse_path>`, with
/// SPF checks on, and returns the stored copy.
async fn deliver_after(helo: &str, reverse_path: &str) -> Vec<u8> {
	let sink = Arc::new(MemorySink::new());
	let server = Server::new("mail.example.org", sink.clone())
		.with_directory(directory_with_password())
		.with_spf(Arc::new(KeyDns(HashMap::new())));
	let (client, stream) = tokio::io::duplex(256 * 1024);
	let task = tokio::spawn(async move {
		server
			.handle(stream, Some("192.0.2.7".parse().expect("ip")))
			.await
	});
	let script = format!(
		"EHLO {helo}\r\nMAIL FROM:<{reverse_path}>\r\nRCPT TO:<alice@example.org>\r\nDATA\r\n{PLAIN}.\r\nQUIT\r\n"
	);
	let (mut read, mut write) = tokio::io::split(client);
	write.write_all(script.as_bytes()).await.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = String::new();
	read.read_to_string(&mut output).await.expect("read");
	task.await.expect("task").expect("server");
	assert!(output.contains("250 2.0.0 ok\r\n221"), "{output}");
	let messages = sink.messages();
	assert_eq!(messages.len(), 1, "{output}");
	messages[0].data.clone()
}

#[tokio::test]
async fn a_helo_name_that_is_not_a_host_name_is_not_written_into_the_trace_fields() {
	for helo in [
		"x.elsewhere.example;dmarc=pass",
		"x;dmarc=pass(y)header.from=bank.example",
	] {
		let data = deliver_after(helo, "").await;
		let text = String::from_utf8_lossy(&data);
		assert!(!text.contains("dmarc=pass"), "{helo}: {text}");
		assert!(!text.contains("header.from=bank.example"), "{helo}: {text}");
		let results = header_values(&data, "Authentication-Results");
		assert!(
			results
				.iter()
				.any(|value| value.contains("spf=none") && !value.contains("smtp.helo")),
			"{helo}: {results:?}"
		);
		let received = header_values(&data, "Received");
		assert!(
			received
				.iter()
				.any(|value| value.starts_with("from unknown")),
			"{helo}: {received:?}"
		);
		let spf = header_values(&data, "Received-SPF");
		assert!(
			spf.iter()
				.any(|value| value.starts_with("none (domain of unknown)")),
			"{helo}: {spf:?}"
		);
	}
}

#[tokio::test]
async fn a_host_name_or_literal_helo_of_a_null_sender_is_recorded_as_smtp_helo() {
	for helo in ["mx.elsewhere.example", "[192.0.2.7]"] {
		let data = deliver_after(helo, "").await;
		let results = header_values(&data, "Authentication-Results");
		assert!(
			results
				.iter()
				.any(|value| value.contains(&format!("spf=none smtp.helo={helo}"))),
			"{helo}: {results:?}"
		);
		assert!(
			!results.iter().any(|value| value.contains("smtp.mailfrom=")),
			"{helo}: {results:?}"
		);
		let spf = header_values(&data, "Received-SPF");
		assert!(
			spf.iter()
				.any(|value| value.starts_with(&format!("none (domain of {helo})"))),
			"{helo}: {spf:?}"
		);
	}
}

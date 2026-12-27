//! A message whose first line starts with a space or a tab is refused with
//! `554 5.6.0` on DATA and on BDAT, signed in or not, and never reaches the
//! sink: that line would read as a continuation of the header the server
//! writes in front of it.

use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::tests_auth::directory_with_password;
use super::*;
use crate::dkim::test_support::KeyDns;
use crate::smtp::sink::MemorySink;

/// A message whose first line continues a header it does not contain.
const CONTINUED: &str = "\t; dkim=pass header.d=bank.example\r\nFrom: eve@sender.example\r\nTo: alice@example.org\r\nSubject: hi\r\n\r\nbody\r\n";

/// Sends `data` after EHLO, MAIL and RCPT, on DATA or on one BDAT chunk,
/// and returns everything the server answered.
async fn send(server: Server, data: &str, bdat: bool) -> String {
	let (client, stream) = tokio::io::duplex(256 * 1024);
	let task = tokio::spawn(async move {
		server
			.handle(stream, Some("192.0.2.7".parse().expect("ip")))
			.await
	});
	let mut script =
		"EHLO prior.example\r\nMAIL FROM:<eve@sender.example>\r\nRCPT TO:<alice@example.org>\r\n"
			.to_string();
	if bdat {
		script.push_str(&format!("BDAT {} LAST\r\n{data}QUIT\r\n", data.len()));
	} else {
		script.push_str(&format!("DATA\r\n{data}.\r\nQUIT\r\n"));
	}
	let (mut read, mut write) = tokio::io::split(client);
	write.write_all(script.as_bytes()).await.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = String::new();
	read.read_to_string(&mut output).await.expect("read");
	task.await.expect("task").expect("server");
	output
}

#[tokio::test]
async fn a_message_that_begins_with_white_space_is_refused_on_data_and_bdat() {
	for bdat in [false, true] {
		for checks in [false, true] {
			let sink = Arc::new(MemorySink::new());
			let mut server = Server::new("mail.example.org", sink.clone())
				.with_directory(directory_with_password());
			if checks {
				server = server.with_spf(Arc::new(KeyDns(HashMap::new())));
			}
			let output = send(server, CONTINUED, bdat).await;
			assert!(
				output.contains("554 5.6.0 "),
				"BDAT={bdat}, checks={checks}: {output}"
			);
			assert!(
				sink.messages().is_empty(),
				"BDAT={bdat}, checks={checks}: a refused message must not reach the sink"
			);
		}
	}
}

#[tokio::test]
async fn a_signed_in_submission_that_begins_with_white_space_is_refused_the_same_way() {
	let sink = Arc::new(MemorySink::new());
	let answer = super::super::scanning::tests_virus::submit(sink.clone(), CONTINUED).await;
	assert!(answer.contains("554 5.6.0 "), "{answer}");
	assert!(sink.messages().is_empty(), "{answer}");
}

#[tokio::test]
async fn a_continuation_inside_the_header_block_is_still_delivered() {
	let data = "From: eve@sender.example\r\nSubject: hi\r\n\tthere\r\nTo: alice@example.org\r\n\r\nbody\r\n";
	for bdat in [false, true] {
		let sink = Arc::new(MemorySink::new());
		let server =
			Server::new("mail.example.org", sink.clone()).with_directory(directory_with_password());
		let output = send(server, data, bdat).await;
		assert!(
			output.contains("250 2.0.0 ok\r\n221"),
			"BDAT={bdat}: {output}"
		);
		assert_eq!(sink.messages().len(), 1, "BDAT={bdat}: {output}");
	}
}

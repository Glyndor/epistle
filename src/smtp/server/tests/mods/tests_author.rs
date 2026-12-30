//! Inbound DMARC against the From field a reader sees (RFC 7489 section
//! 6.6.1): a message with two From fields fails, and an address tucked in
//! a comment does not stand in for the author.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::smtp::sink::MemorySink;

type DnsFuture<'a, T> =
	std::pin::Pin<Box<dyn Future<Output = Result<T, crate::spf::DnsFailure>> + Send + 'a>>;

/// SPF passes 192.0.2.7 for sender.example; bank.example publishes
/// `p=reject`; every other name is empty.
struct BankDns;

impl crate::spf::DnsLookup for BankDns {
	fn txt(&self, name: &str) -> DnsFuture<'_, Vec<String>> {
		let records = match name {
			"sender.example" => vec!["v=spf1 ip4:192.0.2.0/24 -all".to_string()],
			"_dmarc.bank.example" => vec!["v=DMARC1; p=reject".to_string()],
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

/// Deliver `headers` from eve@sender.example to bob@example.org; return
/// the server output and the stored messages.
async fn receive(headers: &str) -> (String, Arc<MemorySink>) {
	receive_bytes(headers.as_bytes()).await
}

/// [`receive`] for a header block that is not UTF-8.
async fn receive_bytes(headers: &[u8]) -> (String, Arc<MemorySink>) {
	let sink = Arc::new(MemorySink::new());
	let directory = DirectoryHandle::new(Directory::new(
		["example.org".to_string()],
		[("bob@example.org".to_string(), "bob".to_string())],
	));
	let server = Server::new("mail.example.org", sink.clone() as Arc<dyn MessageSink>)
		.with_directory(directory)
		.with_spf(Arc::new(BankDns));
	let (client, server_stream) = tokio::io::duplex(64 * 1024);
	let peer = Some("192.0.2.7".parse().expect("ip"));
	let task = tokio::spawn(async move { server.handle(server_stream, peer).await });
	let mut script = b"EHLO client.sender.example\r\nMAIL FROM:<eve@sender.example>\r\n\
		 RCPT TO:<bob@example.org>\r\nDATA\r\n"
		.to_vec();
	script.extend_from_slice(headers);
	script.extend_from_slice(b"Subject: hi\r\n\r\nhello\r\n.\r\nQUIT\r\n");
	let (mut read, mut write) = tokio::io::split(client);
	write.write_all(&script).await.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = Vec::new();
	read.read_to_end(&mut output).await.expect("read");
	task.await.expect("task").expect("server result");
	(String::from_utf8(output).expect("ascii"), sink)
}

fn stored(sink: &MemorySink) -> String {
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	String::from_utf8_lossy(&messages[0].data).into_owned()
}

/// Two From fields name two domains. The policy of each is evaluated and the
/// strictest of those that fail is applied: sender.example passes, and
/// bank.example's `p=reject` refuses the message.
#[tokio::test]
async fn two_from_fields_fail_dmarc() {
	let (output, sink) = receive("From: eve@sender.example\r\nFrom : ceo@bank.example\r\n").await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn two_from_domains_in_one_field_apply_the_strictest_failing_policy() {
	let (output, sink) = receive("From: ceo@bank.example, eve@sender.example\r\n").await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

/// Two From domains that both fail, one of them under `p=reject`: the reject
/// policy of the failing domain applies, and the other domain does not
/// change the outcome.
#[tokio::test]
async fn a_failing_from_naming_two_domains_takes_the_reject_policy_of_one() {
	let (output, sink) = receive("From: ceo@bank.example, boss@other.example\r\n").await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn a_trailing_dot_on_the_from_domain_is_the_policy_domain() {
	let (output, sink) = receive("From: ceo@bank.example.\r\n").await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn a_from_with_a_non_utf8_address_is_filed_in_junk_not_refused() {
	let (output, sink) = receive_bytes(b"From: ceo\xff@bank.example\r\n").await;
	assert!(output.contains("250 2.0.0"), "{output}");
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	assert_eq!(messages[0].mailbox.as_deref(), Some("Junk"));
}

#[tokio::test]
async fn a_non_utf8_byte_in_another_field_does_not_turn_dmarc_off() {
	let (output, sink) = receive_bytes(b"From: ceo@bank.example\r\nX-Note: \xff\r\n").await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn an_address_in_a_comment_does_not_dodge_the_author_policy() {
	let (output, sink) = receive("From: ceo@bank.example (eve@sender.example)\r\n").await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

/// A From field of `addresses`, one to a line.
fn from_list(addresses: impl IntoIterator<Item = String>) -> String {
	let list: Vec<String> = addresses.into_iter().collect();
	format!("From: {}\r\n", list.join(",\r\n "))
}

#[tokio::test]
async fn a_hundred_and_one_addresses_of_a_reject_domain_are_refused() {
	let from = from_list((0..101).map(|n| format!("u{n}@bank.example")));
	let (output, sink) = receive(&from).await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn a_reject_domain_after_a_hundred_addresses_is_still_applied() {
	let from = from_list(
		(0..100)
			.map(|n| format!("u{n}@sender.example"))
			.chain(["ceo@bank.example".to_string()]),
	);
	let (output, sink) = receive(&from).await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn a_reject_domain_among_more_than_are_evaluated_is_still_applied() {
	let from = from_list(
		["ceo@bank.example".to_string()]
			.into_iter()
			.chain((0..11).map(|n| format!("u@d{n}.example"))),
	);
	let (output, sink) = receive(&from).await;
	assert!(
		output.contains("550 5.7.1 rejected by DMARC policy"),
		"{output}"
	);
	assert!(sink.messages().is_empty());
}

#[tokio::test]
async fn more_domains_than_are_evaluated_without_a_reject_are_filed_in_junk() {
	let from = from_list((0..11).map(|n| format!("u@d{n}.example")));
	let (output, sink) = receive(&from).await;
	assert!(output.contains("250 2.0.0"), "{output}");
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	assert_eq!(messages[0].mailbox.as_deref(), Some("Junk"));
}

#[tokio::test]
async fn the_author_domain_is_recorded() {
	let (_, sink) = receive("From: Eve <eve@sender.example>\r\n").await;
	let data = stored(&sink);
	assert!(
		data.contains("\tdmarc=none header.from=sender.example"),
		"{data}"
	);
}

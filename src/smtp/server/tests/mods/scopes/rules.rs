//! The per address rules on the wire: a sender that is not on the list is
//! refused at `RCPT TO`, and a sender that is on it must also have been
//! verified, which is only known after the message arrived.

use super::*;
use crate::address_rules::AddressRules;

const PASS: &str = "v=spf1 ip4:192.0.2.0/24 -all";
const NOT_ACCEPTED: &str = "550 5.7.1 sender not accepted for this recipient";
const NOT_VERIFIED: &str = "550 5.7.1 sender not verified for this recipient";

/// A server for `example.org` where bob accepts mail only from `allow_from`.
fn rules_server(sink: &Arc<MemorySink>, allow_from: &[&str]) -> Server {
	let rules = AddressRules {
		allow_from: allow_from.iter().map(|entry| entry.to_string()).collect(),
		..AddressRules::default()
	};
	let directory = DirectoryHandle::new(
		Directory::new(
			["example.org".to_string()],
			[
				("bob@example.org".to_string(), "bob".to_string()),
				("carol@example.org".to_string(), "carol".to_string()),
			],
		)
		.with_rules(
			[("bob".to_string(), rules)],
			Vec::<(String, AddressRules)>::new(),
		),
	);
	Server::new("mail.example.org", sink.clone() as Arc<dyn MessageSink>).with_directory(directory)
}

async fn deliver(server: Server, sink: &Arc<MemorySink>, envelope: &str) -> Run {
	run(
		server,
		sink,
		&script(envelope, &["bob@example.org"], &plain(envelope)),
	)
	.await
}

#[tokio::test]
async fn a_listed_sender_that_passed_spf_is_delivered() {
	let sink = Arc::new(MemorySink::new());
	let server = rules_server(&sink, &["partner.example.net"])
		.with_spf(dns(&[("partner.example.net", PASS)]));
	let run = deliver(server, &sink, "a@partner.example.net").await;
	assert_eq!(run.messages.len(), 1, "{}", run.output);
	assert!(!run.output.contains("5.7.1"), "{}", run.output);
}

#[tokio::test]
async fn a_listed_sender_nobody_verified_is_refused_after_the_data_and_nothing_is_stored() {
	let sink = Arc::new(MemorySink::new());
	// No SPF record: the envelope sender is a claim, not a fact.
	let server = rules_server(&sink, &["partner.example.net"]).with_spf(dns(&[]));
	let run = deliver(server, &sink, "a@partner.example.net").await;
	assert!(run.output.contains(NOT_VERIFIED), "{}", run.output);
	assert!(run.messages.is_empty());
}

#[tokio::test]
async fn without_a_resolver_nothing_is_verified() {
	let sink = Arc::new(MemorySink::new());
	let server = rules_server(&sink, &["partner.example.net"]);
	let run = deliver(server, &sink, "a@partner.example.net").await;
	assert!(run.output.contains(NOT_VERIFIED), "{}", run.output);
	assert!(run.messages.is_empty());
}

#[tokio::test]
async fn a_sender_off_the_list_is_refused_at_rcpt_with_no_message() {
	let sink = Arc::new(MemorySink::new());
	let server =
		rules_server(&sink, &["partner.example.net"]).with_spf(dns(&[("other.example.net", PASS)]));
	let run = deliver(server, &sink, "a@other.example.net").await;
	assert!(run.output.contains(NOT_ACCEPTED), "{}", run.output);
	assert!(!run.output.contains(NOT_VERIFIED), "{}", run.output);
	assert!(run.messages.is_empty());
}

#[tokio::test]
async fn an_empty_list_asks_for_no_proof() {
	let sink = Arc::new(MemorySink::new());
	let server = rules_server(&sink, &[]).with_spf(dns(&[]));
	let run = deliver(server, &sink, "a@anyone.example.net").await;
	assert_eq!(run.messages.len(), 1, "{}", run.output);
}

#[tokio::test]
async fn a_recipient_that_asks_for_proof_does_not_take_the_others_down() {
	let sink = Arc::new(MemorySink::new());
	// Nobody verified the sender: bob lists his senders, carol does not.
	let server = rules_server(&sink, &["partner.example.net"]).with_spf(dns(&[]));
	let run = run(
		server,
		&sink,
		&script(
			"a@partner.example.net",
			&["bob@example.org", "carol@example.org"],
			&plain("a@partner.example.net"),
		),
	)
	.await;
	assert!(!run.output.contains(NOT_VERIFIED), "{}", run.output);
	assert_eq!(run.messages.len(), 1, "{}", run.output);
	assert_eq!(run.messages[0].recipients, ["carol@example.org"]);
}

#[tokio::test]
async fn a_local_account_that_signed_in_counts_as_verified() {
	let sink = Arc::new(MemorySink::new());
	let server = rules_server(&sink, &["alice@example.org"]);
	let mut message = AcceptedMessage {
		reverse_path: "alice@example.org".to_string(),
		recipients: vec!["bob@example.org".to_string()],
		sender_verified: true,
		..AcceptedMessage::default()
	};
	assert!(server.withhold_unverified(&mut message).is_none());
	assert_eq!(message.recipients, ["bob@example.org"]);
	message.sender_verified = false;
	let refusal = server
		.withhold_unverified(&mut message)
		.expect("a claim is refused when nobody else is left");
	assert_eq!(refusal.code(), 550);
	assert!(message.recipients.is_empty());
}

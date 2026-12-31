//! A message that asked for REQUIRETLS (RFC 8689): it reaches a direct MX
//! only over a verified mail server, a smarthost may not lower the request,
//! and the failure report and delay warning of such a message ask for it too.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::policy_matrix::{Mx, MxDns, Seen, Sts, Tlsa, attempt_cell, attempt_cell_with_mx_list};
use super::*;
use crate::config::{OutboundTls, Transport, TransportKind};
use crate::queue::tests::test_remote::FakeRemote;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MemorySink, MessageSink};
use crate::storage::RecipientStatus;

const DATA: &[u8] = b"From: alice@sender.example\r\nSubject: hi\r\n\r\nbody\r\n";

fn message(require_tls: bool) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "alice@sender.example".into(),
		recipients: vec!["bob@remote.example".to_string()],
		data: DATA.to_vec(),
		require_tls,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

fn stored(dir: &std::path::Path, require_tls: bool) -> FsSpool {
	let spool = FsSpool::open(dir).expect("spool");
	spool
		.store(&message(require_tls), None, &BTreeMap::new())
		.expect("store");
	spool
}

/// A smarthost on loopback that offers no STARTTLS and accepts what it is
/// sent. Returns its port and the commands it read.
async fn smarthost() -> (u16, Arc<Mutex<Vec<String>>>) {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let port = listener.local_addr().expect("address").port();
	let seen = Arc::new(Mutex::new(Vec::new()));
	let log = Arc::clone(&seen);
	tokio::spawn(async move {
		let Ok((stream, _)) = listener.accept().await else {
			return;
		};
		let (read, mut write) = stream.into_split();
		let mut read = BufReader::new(read);
		if write.write_all(b"220 smarthost ready\r\n").await.is_err() {
			return;
		}
		let mut line = String::new();
		let mut in_data = false;
		loop {
			line.clear();
			if read.read_line(&mut line).await.unwrap_or(0) == 0 {
				break;
			}
			let command = line.trim_end().to_string();
			if in_data {
				if command == "." {
					in_data = false;
					let _ = write.write_all(b"250 queued\r\n").await;
				}
				continue;
			}
			log.lock().expect("log").push(command.clone());
			let reply: &[u8] = if command.starts_with("EHLO") {
				b"250 smarthost\r\n"
			} else if command == "DATA" {
				in_data = true;
				b"354 go ahead\r\n"
			} else if command == "QUIT" {
				b"221 bye\r\n"
			} else {
				b"250 ok\r\n"
			};
			let _ = write.write_all(reply).await;
			if command == "QUIT" {
				break;
			}
		}
	});
	(port, seen)
}

fn relay_to(port: u16) -> Transport {
	Transport {
		account: None,
		domain: None,
		kind: TransportKind::Relay,
		host: Some("127.0.0.1".into()),
		port: Some(port),
		starttls: None,
		tls: None,
		username: None,
		password: None,
		socks_proxy: None,
		enabled: true,
	}
}

#[tokio::test]
async fn requiretls_needs_a_dnssec_secure_mx_or_an_enforce_policy() {
	// A certificate that passes PKIX, but the MX answer is unsigned and no
	// enforce policy covers the host: the message waits.
	let unsigned = (
		Sts::None,
		Tlsa::Absent,
		Mx::Good,
		OutboundTls::Strict,
		MxDns::Insecure,
	);
	assert_eq!(attempt_cell(unsigned, &message(true)).await, Seen::Deferred);
	// The same MX with a signed answer is delivered over verified TLS.
	let signed = (
		Sts::None,
		Tlsa::Absent,
		Mx::Good,
		OutboundTls::Strict,
		MxDns::Secure,
	);
	assert_eq!(
		attempt_cell(signed, &message(true)).await,
		Seen::DeliveredTls
	);
	// An enforce policy that permits the host verifies it, signed or not.
	let enforced = (
		Sts::Enforce,
		Tlsa::Absent,
		Mx::Good,
		OutboundTls::Strict,
		MxDns::Insecure,
	);
	assert_eq!(
		attempt_cell(enforced, &message(true)).await,
		Seen::DeliveredTls
	);
}

/// A testing policy is not enforced, so it verifies no host: an unsigned MX
/// that the policy would cover is still not taken for a verified one.
#[tokio::test]
async fn a_testing_policy_does_not_verify_an_unsigned_mx_for_requiretls() {
	let cell = (
		Sts::Testing,
		Tlsa::Absent,
		Mx::Good,
		OutboundTls::Strict,
		MxDns::Insecure,
	);
	assert_eq!(attempt_cell(cell, &message(true)).await, Seen::Deferred);
}

/// An enforce policy whose `mx:` list does not permit the host does not
/// verify it either, signed or not.
#[tokio::test]
async fn an_enforce_policy_that_does_not_permit_the_host_defers_requiretls() {
	let cell = (
		Sts::Enforce,
		Tlsa::Absent,
		Mx::Good,
		OutboundTls::Strict,
		MxDns::Insecure,
	);
	assert_eq!(
		attempt_cell_with_mx_list(cell, "other.remote.example", &message(true)).await,
		Seen::Deferred
	);
}

#[tokio::test]
async fn a_smarthost_without_starttls_is_not_sent_a_requiretls_message_in_clear() {
	let (port, seen) = smarthost().await;
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = Worker::new(
		stored(dir.path(), true),
		Arc::new(FakeRemote::default()),
		"mail.sender.example",
	)
	.with_transports(vec![relay_to(port)]);
	assert_eq!(worker.pass().await.expect("pass"), 0);
	let left = worker.spool.list().expect("list");
	assert_eq!(left.len(), 1, "kept for another try");
	let envelope = worker.spool.load_envelope(left[0]).expect("envelope");
	assert!(
		envelope
			.last_error
			.as_deref()
			.is_some_and(|reason| reason.starts_with("4.7.10 ")),
		"{:?}",
		envelope.last_error
	);
	let commands = seen.lock().expect("log").clone();
	assert!(
		!commands.iter().any(|line| line.starts_with("MAIL FROM")),
		"{commands:?}"
	);
}

/// Without the request, the same smarthost is sent the message in clear, as
/// before.
#[tokio::test]
async fn a_smarthost_without_starttls_still_takes_an_ordinary_message() {
	let (port, seen) = smarthost().await;
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = Worker::new(
		stored(dir.path(), false),
		Arc::new(FakeRemote::default()),
		"mail.sender.example",
	)
	.with_transports(vec![relay_to(port)]);
	assert_eq!(worker.pass().await.expect("pass"), 1);
	let commands = seen.lock().expect("log").clone();
	assert!(
		commands.contains(&"MAIL FROM:<alice@sender.example>".to_string()),
		"{commands:?}"
	);
}

/// The failure report of a message that asked for REQUIRETLS asks for it
/// too; that of any other message does not.
#[tokio::test]
async fn the_failure_report_keeps_the_requirement() {
	for requested in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let spool = stored(dir.path(), requested);
		let id = spool.list().expect("list")[0];
		spool
			.update_envelope(id, |envelope| {
				let mut state = envelope.recipient_state("bob@remote.example");
				state.status = RecipientStatus::Failed;
				state.last_error = Some("550 5.1.1 no such user".into());
				envelope.set_recipient_state("bob@remote.example", state);
				envelope.settle();
			})
			.expect("update");
		let bounces = Arc::new(MemorySink::new());
		let worker = Worker::new(
			spool,
			Arc::new(FakeRemote::default()),
			"mail.sender.example",
		)
		.with_bounce_sink(bounces.clone() as Arc<dyn MessageSink>);
		assert!(worker.report_failures(id).expect("report"));
		let sent = bounces.messages();
		assert_eq!(sent.len(), 1, "one failure report");
		assert_eq!(sent[0].require_tls, requested);
		// The report then goes out through the queue like any message: a
		// sender whose mail servers are not verified refuses it.
		let queued = tempfile::tempdir().expect("tempdir");
		let report_spool = FsSpool::open(queued.path()).expect("spool");
		report_spool
			.store(&sent[0], None, &BTreeMap::new())
			.expect("store");
		let remote = FakeRemote::default();
		let report_worker = Worker::new(
			report_spool,
			Arc::new(remote.clone()),
			"mail.sender.example",
		);
		let delivered = report_worker.pass().await.expect("pass");
		if requested {
			assert_eq!(delivered, 0, "not sent to unverified mail servers");
			let left = report_worker.spool.list().expect("list");
			assert_eq!(left.len(), 1, "kept for another try");
			let envelope = report_worker
				.spool
				.load_envelope(left[0])
				.expect("envelope");
			assert!(
				envelope
					.last_error
					.as_deref()
					.is_some_and(|reason| reason.starts_with("4.7.30 ")),
				"{:?}",
				envelope.last_error
			);
			assert_eq!(remote.copies("alice@sender.example"), 0);
		} else {
			assert_eq!(delivered, 1, "the report of an ordinary message goes out");
			assert_eq!(remote.copies("alice@sender.example"), 1);
		}
	}
}

/// The delay warning of a message that asked for REQUIRETLS asks for it too;
/// that of any other message does not.
#[tokio::test]
async fn the_delay_warning_keeps_the_requirement() {
	for requested in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let spool = stored(dir.path(), requested);
		let id = spool.list().expect("list")[0];
		let bounces = Arc::new(MemorySink::new());
		let worker = Worker::new(
			spool,
			Arc::new(FakeRemote::default()),
			"mail.sender.example",
		)
		.with_bounce_sink(bounces.clone() as Arc<dyn MessageSink>);
		worker.warn_delayed(id);
		let sent = bounces.messages();
		assert_eq!(sent.len(), 1, "one delay warning");
		assert_eq!(sent[0].require_tls, requested);
	}
}

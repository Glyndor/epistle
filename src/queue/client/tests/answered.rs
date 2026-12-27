//! What the reply to a recipient or to the final dot says about the address:
//! a refusal names its own recipient, and the reply to the final dot names one
//! only when a single recipient was accepted. A dropped connection names none.

use super::*;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

/// How the peer answers the final dot.
#[derive(Clone, Copy)]
enum AtEnd {
	Reply(&'static str),
	Drop,
}

/// A plaintext peer that answers the `RCPT TO` lines in order with `replies`
/// (250 once they run out), then answers the final dot as `at_end` says.
async fn scripted_peer(stream: DuplexStream, replies: Vec<&'static str>, at_end: AtEnd) {
	let (read, mut write) = tokio::io::split(stream);
	let mut read = BufReader::new(read);
	let mut raw = Vec::new();
	let mut replies = replies.into_iter();
	let mut in_data = false;
	write
		.write_all(b"220 mx.example.org ready\r\n")
		.await
		.expect("greeting");
	while read.read_until(b'\n', &mut raw).await.expect("read") > 0 {
		let line = String::from_utf8_lossy(&raw).trim_end().to_string();
		raw.clear();
		if in_data {
			if line == "." {
				in_data = false;
				match at_end {
					AtEnd::Reply(reply) => write.write_all(reply.as_bytes()).await.expect("end"),
					AtEnd::Drop => return,
				}
			}
			continue;
		}
		let reply = if line.starts_with("EHLO") {
			"250 mx.example.org\r\n"
		} else if line.starts_with("RCPT") {
			replies.next().unwrap_or("250 ok\r\n")
		} else if line.starts_with("DATA") {
			in_data = true;
			"354 end with a dot\r\n"
		} else if line.starts_with("QUIT") {
			return;
		} else {
			"250 ok\r\n"
		};
		write.write_all(reply.as_bytes()).await.expect("reply");
	}
}

#[tokio::test]
async fn the_answers_name_only_the_recipients_they_are_about() {
	let a = "a@example.org".to_string();
	let b = "b@example.org".to_string();
	let cases: [(Vec<&'static str>, AtEnd, Vec<String>); 4] = [
		// One accepted and the other refused, then the connection drops: the
		// refusal names its recipient, the dropped reply names no one.
		(
			vec!["250 ok\r\n", "550 no such user\r\n"],
			AtEnd::Drop,
			vec![b.clone()],
		),
		// Both accepted, the connection drops: no one is named.
		(vec!["250 ok\r\n", "250 ok\r\n"], AtEnd::Drop, Vec::new()),
		// One refused, the other accepted alone: the final-dot refusal is
		// about the lone recipient.
		(
			vec!["550 no such user\r\n", "250 ok\r\n"],
			AtEnd::Reply("554 5.6.0 rejected\r\n"),
			vec![a.clone(), b.clone()],
		),
		// Both accepted: the final-dot refusal cannot be pinned on one.
		(
			vec!["250 ok\r\n", "250 ok\r\n"],
			AtEnd::Reply("554 5.6.0 rejected\r\n"),
			Vec::new(),
		),
	];
	for (replies, at_end, expected) in cases {
		let (client, server) = tokio::io::duplex(64 * 1024);
		let peer = tokio::spawn(scripted_peer(server, replies.clone(), at_end));
		let mut trace = Trace::default();
		let _ = deliver_each(
			client,
			"mx.example.org",
			"mail.sender.example",
			"alice@sender.example",
			&[a.clone(), b.clone()],
			b"Subject: hi\r\n\r\nbody\r\n",
			false,
			false,
			None,
			&TlsaRrset::Absent,
			OutboundTls::Opportunistic,
			&mut trace,
		)
		.await;
		peer.await.expect("peer");
		assert_eq!(trace.answered, expected, "replies {replies:?}");
	}
}

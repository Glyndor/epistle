//! `[queue] address_family` and an exchanger with IPv6 and IPv4 addresses:
//! the one that answers gets the mail in the same attempt, and the delivery
//! log says which were tried.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

use crate::config::{AddressFamily, Transport, TransportKind};
use crate::queue::Worker;
use crate::queue::client::DeliveryError;
use crate::queue::resolver::{BoxedStream, ConnectFuture, Connection, Connector, connect_any};
use crate::smtp::session::AcceptedMessage;
use crate::storage::{DeliveryLog, FsSpool, RecipientStatus};

const HOST: &str = "mx.remote.example";

/// An exchanger whose IPv6 addresses never answer and whose IPv4 one does.
struct SilentIpv6;

impl Connector for SilentIpv6 {
	fn connect(&self, _domain: &str, _policy: Option<&crate::mtasts::Policy>) -> ConnectFuture<'_> {
		Box::pin(async {
			let addresses: Vec<SocketAddr> =
				["[2001:db8::1]:25", "192.0.2.1:25", "[2001:db8::2]:25"]
					.iter()
					.map(|address| address.parse().expect("socket address"))
					.collect();
			let (stream, peer) = connect_any(&addresses, |address| async move {
				if address.is_ipv6() {
					return std::future::pending().await;
				}
				let (client, server) = tokio::io::duplex(64 * 1024);
				tokio::spawn(answer(server));
				Ok((client, address.ip()))
			})
			.await
			.map_err(|error| DeliveryError::Transient(error.to_string()))?;
			let mut connection = Connection::new(Box::new(stream) as BoxedStream, HOST.to_string());
			connection.peer_ip = Some(peer);
			Ok(connection)
		})
	}
}

async fn answer(stream: DuplexStream) {
	let (read, mut write) = tokio::io::split(stream);
	let mut read = BufReader::new(read);
	if write.write_all(b"220 ready\r\n").await.is_err() {
		return;
	}
	let mut line = String::new();
	let mut in_data = false;
	loop {
		line.clear();
		if read.read_line(&mut line).await.unwrap_or(0) == 0 {
			break;
		}
		let command = line.trim_end();
		let reply: &[u8] = if in_data {
			if command != "." {
				continue;
			}
			in_data = false;
			b"250 queued\r\n"
		} else if command == "DATA" {
			in_data = true;
			b"354 go ahead\r\n"
		} else {
			b"250 ok\r\n"
		};
		let _ = write.write_all(reply).await;
	}
}

/// A worker with one queued message and a delivery log.
fn worker(dir: &std::path::Path) -> Worker {
	queued(dir, Arc::new(SilentIpv6), &["bob@remote.example"])
}

/// A worker over `connector`, with a delivery log and one queued message for
/// each of `recipients`.
fn queued(dir: &std::path::Path, connector: Arc<dyn Connector>, recipients: &[&str]) -> Worker {
	let spool = FsSpool::open(dir).expect("spool");
	for recipient in recipients {
		spool
			.store(
				&AcceptedMessage {
					reverse_path: "alice@sender.example".into(),
					recipients: vec![recipient.to_string()],
					data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
					require_tls: false,
					mailbox: None,
					tlsrpt_verified: false,
					sender_verified: false,
					no_dsn: Vec::new(),
				},
				None,
				&BTreeMap::new(),
			)
			.expect("store");
	}
	Worker::new(spool, connector, "mail.sender.example")
		.with_delivery_log(DeliveryLog::open(dir, 30))
}

#[tokio::test(start_paused = true)]
async fn ipv6_connects_that_time_out_leave_ipv4_to_deliver() {
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path());

	assert_eq!(worker.pass().await.expect("pass"), 1);

	assert!(worker.spool.list().expect("list").is_empty());
	let log = logged(dir.path());
	assert!(
		log.contains(
			"\"addresses\":[{\"address\":\"2001:db8::1\",\
			 \"error\":\"[2001:db8::1]:25 did not answer within 15s\"},\
			 {\"address\":\"192.0.2.1\"}]"
		),
		"{log}"
	);
}

#[tokio::test]
async fn a_relay_of_a_family_switched_off_is_not_reached_and_the_mail_waits() {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let relay = Transport {
		account: None,
		domain: None,
		kind: TransportKind::Relay,
		host: Some("127.0.0.1".into()),
		port: Some(listener.local_addr().expect("address").port()),
		starttls: None,
		tls: None,
		username: None,
		password: None,
		socks_proxy: None,
		enabled: true,
	};
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path())
		.with_transports(vec![relay])
		.with_address_family(AddressFamily::Ipv6Only);

	assert_eq!(worker.pass().await.expect("pass"), 0);

	let id = worker.spool.list().expect("list")[0];
	let state = worker
		.spool
		.load_envelope(id)
		.expect("envelope")
		.recipient_state("bob@remote.example");
	assert_eq!(state.status, RecipientStatus::Pending);
	let reason = state.last_error.unwrap_or_default();
	assert!(reason.starts_with("4.4.4 "), "{reason}");
	assert!(reason.contains("address_family"), "{reason}");
}

/// An exchanger per domain: a first address that fails after the other
/// conversation has had its turn, and a second that answers or not.
struct OnePerDomain {
	second_answers: bool,
}

impl Connector for OnePerDomain {
	fn connect(&self, domain: &str, _policy: Option<&crate::mtasts::Policy>) -> ConnectFuture<'_> {
		let host = format!("mx.{domain}");
		let net = if domain == "one.example" { 1 } else { 2 };
		let answers = self.second_answers;
		Box::pin(async move {
			let addresses: Vec<SocketAddr> =
				[format!("192.0.{net}.1:25"), format!("192.0.{net}.2:25")]
					.iter()
					.map(|address| address.parse().expect("socket address"))
					.collect();
			let (stream, peer) = connect_any(&addresses, |address| async move {
				tokio::time::sleep(std::time::Duration::from_secs(1)).await;
				if address == addresses_first(net) {
					return Err(std::io::Error::other("refused"));
				}
				if !answers {
					return std::future::pending().await;
				}
				let (client, server) = tokio::io::duplex(64 * 1024);
				tokio::spawn(answer(server));
				Ok((client, address.ip()))
			})
			.await
			.map_err(|error| DeliveryError::Transient(error.to_string()))?;
			let mut connection = Connection::new(Box::new(stream) as BoxedStream, host);
			connection.peer_ip = Some(peer);
			Ok(connection)
		})
	}
}

fn addresses_first(net: u8) -> SocketAddr {
	SocketAddr::from(([192, 0, net, 1], 25))
}

fn logged(dir: &std::path::Path) -> String {
	std::fs::read_dir(dir.join("deliverylog"))
		.expect("delivery log")
		.flatten()
		.map(|entry| std::fs::read_to_string(entry.path()).expect("log file"))
		.collect()
}

#[tokio::test(start_paused = true)]
async fn two_conversations_side_by_side_each_log_their_own_addresses() {
	let dir = tempfile::tempdir().expect("tempdir");
	let exchangers = Arc::new(OnePerDomain {
		second_answers: true,
	});
	let worker = queued(
		dir.path(),
		exchangers,
		&["bob@one.example", "bob@two.example"],
	);

	assert_eq!(worker.pass().await.expect("pass"), 2);

	let log = logged(dir.path());
	assert_eq!(log.lines().count(), 2, "{log}");
	for line in log.lines() {
		let (own, other) = match line.contains("bob@one.example") {
			true => (1, 2),
			false => (2, 1),
		};
		assert!(
			line.contains(&format!(
				"\"addresses\":[{{\"address\":\"192.0.{own}.1\",\"error\":\"refused\"}},\
				 {{\"address\":\"192.0.{own}.2\"}}]"
			)),
			"{line}"
		);
		assert!(!line.contains(&format!("192.0.{other}.")), "{line}");
	}
}

#[tokio::test(start_paused = true)]
async fn a_conversation_cut_by_the_attempt_limit_still_logs_what_it_tried() {
	let dir = tempfile::tempdir().expect("tempdir");
	let exchangers = Arc::new(OnePerDomain {
		second_answers: false,
	});
	let mut worker = queued(dir.path(), exchangers, &["bob@one.example"]);
	worker.attempt_limit = std::time::Duration::from_secs(5);

	assert_eq!(worker.pass().await.expect("pass"), 0);

	let log = logged(dir.path());
	assert!(log.contains("delivery attempt timed out after 5s"), "{log}");
	assert!(
		log.contains(
			"\"addresses\":[{\"address\":\"192.0.1.1\",\"error\":\"refused\"},\
			 {\"address\":\"192.0.1.2\",\"error\":\"no answer before the connect ended\"}]"
		),
		"{log}"
	);
}

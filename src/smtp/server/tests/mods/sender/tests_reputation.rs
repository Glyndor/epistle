//! Sender reputation through the SMTP server, against PostgreSQL: what counts
//! and what does not, and the end-to-end case where refused mail makes the
//! next message of its sender land in Rejects. They need `DATABASE_URL` and
//! skip without it, like the other database tests. Each sender domain is
//! unique to its test, so the tests may share one database.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::super::*;
use crate::antispam::hook::{HookVerdict, MailHook};
use crate::antispam::reputation::{Entry, show};
use crate::config::DatabaseTls;
use crate::smtp::directory::Directory;
use crate::smtp::server::{DirectoryHandle, InboundPolicy, Server};
use crate::smtp::sink::MemorySink;

type Answer<'a, T> =
	std::pin::Pin<Box<dyn Future<Output = Result<T, crate::spf::DnsFailure>> + Send + 'a>>;

/// Three clients in three different /24 networks, all allowed by the SPF
/// record of the test domains, so each is a different network to the cap.
const PEERS: [&str; 3] = ["203.0.113.9", "198.51.100.9", "192.0.2.9"];
/// The SPF record every test domain of this module publishes.
const SPF: &str = "v=spf1 ip4:203.0.113.0/24 ip4:198.51.100.0/24 ip4:192.0.2.0/24 -all";
const RECIPIENT: &str = "bob@example.org";

/// The SPF record of `domain`, and nothing for any other name. With `listed`,
/// every name under `bl.example` answers as listed.
struct Dns {
	domain: String,
	listed: bool,
}

impl crate::spf::DnsLookup for Dns {
	fn txt(&self, name: &str) -> Answer<'_, Vec<String>> {
		let answer = if name == self.domain {
			vec![SPF.to_owned()]
		} else {
			Vec::new()
		};
		Box::pin(async move { Ok(answer) })
	}
	fn addresses(&self, name: &str) -> Answer<'_, Vec<std::net::IpAddr>> {
		let listed = self.listed && name.ends_with(".bl.example");
		Box::pin(async move {
			Ok(if listed {
				vec!["127.0.0.2".parse().expect("ip")]
			} else {
				Vec::new()
			})
		})
	}
	fn mx(&self, _name: &str) -> Answer<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// A scanner that refuses or quarantines a message whose body says SPAM, and
/// accepts the rest.
struct Marked(HookVerdict);

impl MailHook for Marked {
	fn scan(&self, raw: &[u8]) -> std::pin::Pin<Box<dyn Future<Output = HookVerdict> + Send + '_>> {
		let verdict = if raw.windows(4).any(|window| window == b"SPAM") {
			self.0
		} else {
			HookVerdict::Accept
		};
		Box::pin(async move { verdict })
	}
}

/// The database, or `None` when this run names none.
async fn pool() -> Option<sqlx::PgPool> {
	let url = std::env::var("DATABASE_URL")
		.ok()
		.filter(|u| !u.is_empty())?;
	Some(
		crate::db::connect(&url, DatabaseTls::Insecure, 5, None)
			.await
			.expect("connect and migrate"),
	)
}

/// A fresh sender domain for one test.
fn domain(tag: &str) -> String {
	format!("{tag}-{}.example", uuid::Uuid::now_v7().simple())
}

/// A message from `domain` whose body says SPAM when `spam`.
fn message(domain: &str, spam: bool) -> String {
	let body = if spam { "SPAM SPAM\r\n" } else { "hello\r\n" };
	format!("From: sender@{domain}\r\nTo: {RECIPIENT}\r\nSubject: test\r\n\r\n{body}")
}

fn server(sink: &Arc<MemorySink>, dns: Dns, verdict: HookVerdict, pool: &sqlx::PgPool) -> Server {
	let directory = DirectoryHandle::new(Directory::new(
		["example.org".to_string()],
		[("bob@example.org".to_string(), "bob".to_string())],
	));
	Server::new("mail.example.org", sink.clone() as Arc<dyn MessageSink>)
		.with_directory(directory)
		.with_spf(Arc::new(dns))
		.with_hook(Arc::new(Marked(verdict)) as Arc<dyn MailHook>)
		.with_reputation_pool(pool.clone())
}

/// Send one message from `sender` through `server` as `peer`, and return the
/// conversation the server answered.
async fn send(server: &Arc<Server>, sender: &str, peer: &str, data: &str) -> String {
	let script = format!(
		"EHLO c.example.net\r\nMAIL FROM:<{sender}>\r\nRCPT TO:<{RECIPIENT}>\r\nDATA\r\n{data}.\r\nQUIT\r\n"
	);
	let (client, server_stream) = tokio::io::duplex(64 * 1024);
	let peer: std::net::IpAddr = peer.parse().expect("ip");
	let served = Arc::clone(server);
	let task = tokio::spawn(async move { served.handle(server_stream, Some(peer)).await });
	let (mut read, mut write) = tokio::io::split(client);
	write.write_all(script.as_bytes()).await.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = Vec::new();
	read.read_to_end(&mut output).await.expect("read");
	task.await.expect("task").expect("server result");
	String::from_utf8(output).expect("ascii")
}

/// The tally of `domain` once `done` says it is settled. The counts are
/// written in the background, so a test waits for them to land.
async fn settled(pool: &sqlx::PgPool, domain: &str, done: impl Fn(&Entry) -> bool) -> Entry {
	for _ in 0..100 {
		if let Some(entry) = show(pool, 30, domain).await.expect("show")
			&& done(&entry)
		{
			return entry;
		}
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	panic!("the tally of {domain} did not settle");
}

/// Give a background write time to land before asserting that none did.
async fn quiet() {
	tokio::time::sleep(Duration::from_millis(400)).await;
}

/// The end to end case: refused mail from one sender, one message from each
/// of three networks, is judged by the next message of that sender, which is
/// filed in Rejects.
#[tokio::test]
async fn refused_mail_makes_the_next_message_of_its_sender_land_in_rejects() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("e2e");
	let sender = format!("sender@{domain}");
	let sink = Arc::new(MemorySink::new());
	let refusing = Arc::new(server(
		&sink,
		Dns {
			domain: domain.clone(),
			listed: false,
		},
		HookVerdict::Reject,
		&pool,
	));
	for peer in PEERS {
		let output = send(&refusing, &sender, peer, &message(&domain, true)).await;
		assert!(
			output.contains("550 5.7.1 rejected by scanner"),
			"refused by the scanner: {output}"
		);
	}
	let tally = settled(&pool, &domain, |entry| entry.spam >= 3).await;
	assert_eq!((tally.ham, tally.spam), (0, 3));

	// The next clean message of the sender is judged and filed in Rejects.
	let judging = Arc::new(server(
		&sink,
		Dns {
			domain: domain.clone(),
			listed: false,
		},
		HookVerdict::Reject,
		&pool,
	));
	let output = send(&judging, &sender, PEERS[0], &message(&domain, false)).await;
	assert!(output.contains("250"), "accepted into Rejects: {output}");
	let delivered = sink.messages();
	let last = delivered.last().expect("the clean message was delivered");
	assert_eq!(last.mailbox.as_deref(), Some("Rejects"));
	// Filed in Rejects, it does not count as accepted from its sender.
	quiet().await;
	let after = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("history");
	assert_eq!(after.ham, 0);
}

/// Refused by the scanner: the message counts as spam of its sender.
#[tokio::test]
async fn a_scanner_refusal_counts_as_spam() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("refused");
	let sink = Arc::new(MemorySink::new());
	let server = Arc::new(server(
		&sink,
		Dns {
			domain: domain.clone(),
			listed: false,
		},
		HookVerdict::Reject,
		&pool,
	));
	let output = send(
		&server,
		&format!("a@{domain}"),
		PEERS[0],
		&message(&domain, true),
	)
	.await;
	assert!(output.contains("550 5.7.1 rejected by scanner"), "{output}");
	let tally = settled(&pool, &domain, |entry| entry.spam >= 1).await;
	assert_eq!((tally.ham, tally.spam), (0, 1));
}

/// Quarantined by the scanner: still a quarantine, and it counts as spam.
#[tokio::test]
async fn a_scanner_quarantine_counts_as_spam_and_is_not_a_refusal() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("quarantined");
	let sink = Arc::new(MemorySink::new());
	let server = Arc::new(server(
		&sink,
		Dns {
			domain: domain.clone(),
			listed: false,
		},
		HookVerdict::Quarantine,
		&pool,
	));
	let output = send(
		&server,
		&format!("a@{domain}"),
		PEERS[0],
		&message(&domain, true),
	)
	.await;
	assert!(output.contains("250"), "a quarantine is accepted: {output}");
	assert_eq!(
		sink.messages()
			.last()
			.and_then(|m| m.mailbox.clone())
			.as_deref(),
		Some("Rejects")
	);
	let tally = settled(&pool, &domain, |entry| entry.spam >= 1).await;
	assert_eq!((tally.ham, tally.spam), (0, 1));
}

/// Two refusals from one network within the hour count once.
#[tokio::test]
async fn one_network_counts_spam_once_within_the_hour() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("cap");
	let sink = Arc::new(MemorySink::new());
	let server = Arc::new(server(
		&sink,
		Dns {
			domain: domain.clone(),
			listed: false,
		},
		HookVerdict::Reject,
		&pool,
	));
	for _ in 0..2 {
		send(
			&server,
			&format!("a@{domain}"),
			PEERS[0],
			&message(&domain, true),
		)
		.await;
	}
	quiet().await;
	let tally = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("history");
	assert_eq!(
		tally.spam, 1,
		"the second refusal from the same network does not count"
	);
}

/// A message greylisted on its first attempt is not counted.
#[tokio::test]
async fn greylisted_mail_is_not_counted() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("greylisted");
	let greylist: Arc<dyn crate::antispam::greylist::GreylistStore> =
		Arc::new(crate::antispam::greylist::MemoryGreylist::new());
	let sink = Arc::new(MemorySink::new());
	let server = Arc::new(
		server(
			&sink,
			Dns {
				domain: domain.clone(),
				listed: false,
			},
			HookVerdict::Reject,
			&pool,
		)
		.with_greylist(greylist, 60),
	);
	let output = send(
		&server,
		&format!("a@{domain}"),
		PEERS[0],
		&message(&domain, false),
	)
	.await;
	assert!(
		output.contains("451"),
		"greylisted on the first attempt: {output}"
	);
	quiet().await;
	assert!(show(&pool, 30, &domain).await.expect("show").is_none());
}

/// A sender nobody verified (no SPF pass, no aligned DKIM) is neither judged
/// nor counted, even when its message is refused by the scanner.
#[tokio::test]
async fn an_unverified_sender_is_not_counted() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("unverified");
	let sink = Arc::new(MemorySink::new());
	// The SPF record names some other domain, so this one has none.
	let server = Arc::new(server(
		&sink,
		Dns {
			domain: "elsewhere.example".to_owned(),
			listed: false,
		},
		HookVerdict::Reject,
		&pool,
	));
	let output = send(
		&server,
		&format!("a@{domain}"),
		PEERS[0],
		&message(&domain, true),
	)
	.await;
	assert!(output.contains("550 5.7.1 rejected by scanner"), "{output}");
	quiet().await;
	assert!(show(&pool, 30, &domain).await.expect("show").is_none());
}

/// A DNS blocklist refusal happens before the sender is verified, so it is
/// not counted.
#[tokio::test]
async fn a_dnsbl_refusal_is_not_counted() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("dnsbl");
	let sink = Arc::new(MemorySink::new());
	let server = Arc::new(
		server(
			&sink,
			Dns {
				domain: domain.clone(),
				listed: true,
			},
			HookVerdict::Accept,
			&pool,
		)
		.with_dnsbl(crate::dnsbl::Dnsbl::new(["bl.example".to_string()])),
	);
	let output = send(
		&server,
		&format!("a@{domain}"),
		PEERS[0],
		&message(&domain, false),
	)
	.await;
	assert!(output.contains("554"), "refused by the blocklist: {output}");
	quiet().await;
	assert!(show(&pool, 30, &domain).await.expect("show").is_none());
}

/// Mail delivered to the inbox counts as accepted from its verified sender.
#[tokio::test]
async fn an_inbox_delivery_counts_as_ham() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("ham");
	let sink = Arc::new(MemorySink::new());
	let server = Arc::new(server(
		&sink,
		Dns {
			domain: domain.clone(),
			listed: false,
		},
		HookVerdict::Reject,
		&pool,
	));
	let output = send(
		&server,
		&format!("a@{domain}"),
		PEERS[0],
		&message(&domain, false),
	)
	.await;
	assert!(output.contains("250"), "{output}");
	assert_eq!(sink.messages().last().and_then(|m| m.mailbox.clone()), None);
	let tally = settled(&pool, &domain, |entry| entry.ham >= 1).await;
	assert_eq!((tally.ham, tally.spam), (1, 0));
}

/// A domain listed as shared is kept per full sender address, not per domain.
#[tokio::test]
async fn a_shared_domain_is_kept_per_sender_address() {
	let Some(pool) = pool().await else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = domain("shared");
	let sender = format!("news@{domain}");
	let sink = Arc::new(MemorySink::new());
	let mut policy = InboundPolicy::default();
	policy.reputation_shared = vec![domain.clone()];
	let server = Arc::new(
		server(
			&sink,
			Dns {
				domain: domain.clone(),
				listed: false,
			},
			HookVerdict::Reject,
			&pool,
		)
		.with_inbound_policy(policy),
	);
	send(&server, &sender, PEERS[0], &message(&domain, true)).await;
	let tally = settled(&pool, &sender, |entry| entry.spam >= 1).await;
	assert_eq!(tally.scope, "sender");
	quiet().await;
	assert!(show(&pool, 30, &domain).await.expect("show").is_none());
}

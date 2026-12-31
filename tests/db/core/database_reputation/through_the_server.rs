//! What counts when mail goes through the SMTP server.

use std::sync::Arc;

use epistle::antispam::hook::{HookVerdict, MailHook};
use epistle::antispam::reputation::show;
use epistle::antispam::scopes::Scopes;
use epistle::config::DatabaseTls;
use epistle::smtp::directory::Directory;
use epistle::smtp::server::{DirectoryHandle, MessageSink, Server};
use epistle::smtp::sink::MemorySink;
use epistle::spf::{DnsFailure, DnsLookup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{database_url, fresh_domain};

type Answer<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

/// The TXT records listed, and nothing for any other query.
struct Dns(Vec<(String, &'static str)>);

impl DnsLookup for Dns {
	fn txt(&self, name: &str) -> Answer<'_, Vec<String>> {
		let records = self.0.iter().filter(|(listed, _)| listed == name);
		let answer = records.map(|(_, record)| (*record).to_owned()).collect();
		Box::pin(async move { Ok(answer) })
	}
	fn addresses(&self, _name: &str) -> Answer<'_, Vec<std::net::IpAddr>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn mx(&self, _name: &str) -> Answer<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

struct Refuses;

impl MailHook for Refuses {
	fn scan(
		&self,
		_raw: &[u8],
	) -> std::pin::Pin<Box<dyn Future<Output = HookVerdict> + Send + '_>> {
		Box::pin(async { HookVerdict::Reject })
	}
}

const SPF: &str = "v=spf1 ip4:192.0.2.0/24 -all";

fn server(sink: &Arc<MemorySink>, dns: Dns, pool: &sqlx::PgPool) -> Server {
	let directory = DirectoryHandle::new(Directory::new(
		["example.org".to_string()],
		[("bob@example.org".to_string(), "bob".to_string())],
	));
	Server::new("mail.example.org", sink.clone() as Arc<dyn MessageSink>)
		.with_directory(directory)
		.with_spf(Arc::new(dns))
		.with_reputation_pool(pool.clone())
}

/// The allow list of the server naming `domain`.
fn allowing(domain: &str) -> Arc<Scopes> {
	use std::io::Write;
	let mut file = tempfile::NamedTempFile::new().expect("config file");
	writeln!(
		file,
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
		 domains = [\"example.org\"]\n[antispam.senders]\nallow = [\"{domain}\"]"
	)
	.expect("write config");
	let config = epistle::config::Config::load(file.path()).expect("config loads");
	Arc::new(Scopes::from_config(&config))
}

/// Send one message with envelope `a@domain` and From `author`, give the
/// background writes time to land, and return what the server answered.
async fn send(server: Server, domain: &str, author: &str) -> String {
	let script = format!(
		"EHLO c.example.net\r\nMAIL FROM:<a@{domain}>\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n\
		 From: {author}\r\nSubject: test\r\n\r\nhello\r\n.\r\nQUIT\r\n"
	);
	let (client, stream) = tokio::io::duplex(64 * 1024);
	let server = Arc::new(server);
	let peer = "192.0.2.9".parse().expect("ip");
	let task = tokio::spawn(async move { server.handle(stream, Some(peer)).await });
	let (mut read, mut write) = tokio::io::split(client);
	write.write_all(script.as_bytes()).await.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = String::new();
	read.read_to_string(&mut output).await.expect("read");
	task.await.expect("task").expect("server result");
	tokio::time::sleep(std::time::Duration::from_millis(400)).await;
	output
}

#[tokio::test]
async fn a_favoured_sender_whose_mail_the_scanner_refuses_counts_nothing() {
	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("favoured").to_ascii_lowercase();
	let sink = Arc::new(MemorySink::new());
	let server = server(&sink, Dns(vec![(domain.clone(), SPF)]), &pool)
		.with_scopes(allowing(&domain))
		.with_hook(Arc::new(Refuses));

	let output = send(server, &domain, &format!("a@{domain}")).await;

	assert!(output.contains("550 5.7.1 rejected by scanner"), "{output}");
	assert!(show(&pool, 30, &domain).await.expect("show").is_none());
}

#[tokio::test]
async fn mail_filed_in_junk_by_dmarc_quarantine_alone_counts_nothing() {
	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("dmarc").to_ascii_lowercase();
	let author = fresh_domain("author").to_ascii_lowercase();
	let sink = Arc::new(MemorySink::new());
	let records = vec![
		(domain.clone(), SPF),
		(format!("_dmarc.{author}"), "v=DMARC1; p=quarantine"),
	];
	let server = server(&sink, Dns(records), &pool);

	let output = send(server, &domain, &format!("boss@{author}")).await;

	let delivered = sink.messages();
	assert_eq!(delivered.len(), 1, "{output}");
	assert_eq!(delivered[0].mailbox.as_deref(), Some("Junk"), "{output}");
	for key in [&domain, &author] {
		assert!(show(&pool, 30, key).await.expect("show").is_none());
	}
}

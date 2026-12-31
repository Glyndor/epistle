//! The `domain` label: hosted domains only, off unless asked for, and the sum
//! of a family stays the counter.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::config::Config;
use crate::directory_store::DirectoryHandle;
use crate::smtp::directory::Directory;
use crate::smtp::server::Server;
use crate::smtp::sink::{MemorySink, MessageSink};

fn hosting(domains: &str, extra: &str) -> Config {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let text = format!(
		"hostname = \"mail.a.example\"\n\
		 data_dir = {data_dir:?}\n\
		 domains = {domains}\n\
		 domain_aliases = {{ \"alias.example\" = \"a.example\" }}\n\
		 {extra}"
	);
	Config::parse_text(&text, &data_dir.join("mail.toml")).expect("config")
}

fn config(extra: &str) -> Config {
	hosting("[\"a.example\"]", extra)
}

/// A configuration that hosts `domains` and no alias, so that a domain can be
/// removed from it without leaving an alias that targets it.
fn hosting_without_alias(domains: &str) -> Config {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let text = format!(
		"hostname = \"mail.a.example\"\n\
		 data_dir = {data_dir:?}\n\
		 domains = {domains}\n"
	);
	Config::parse_text(&text, &data_dir.join("mail.toml")).expect("config")
}

#[test]
fn the_label_is_off_unless_asked_for() {
	assert!(!config("").metrics.domain_labels);
	assert!(
		config("[metrics]\ndomain_labels = true\n")
			.metrics
			.domain_labels
	);
	let metrics = Metrics::new();
	metrics.count_under(Counted::Accepted, ["a.example"]);
	let text = metrics.render();
	assert!(text.contains("mail_messages_accepted_total 1\n"), "{text}");
	assert!(!text.contains("domain="), "{text}");
}

#[test]
fn only_a_hosted_domain_is_a_label() {
	let metrics = Metrics::new();
	metrics.label_domains(&config(""));
	for counted in [
		Counted::Accepted,
		Counted::Relayed,
		Counted::Deferred,
		Counted::Bounced,
	] {
		for name in ["ALIAS.example", "elsewhere.example"] {
			metrics.count_under(counted, [name]);
		}
	}

	let text = metrics.render();

	for name in [
		"mail_messages_accepted_total",
		"mail_relayed_total",
		"mail_deferred_total",
		"mail_bounced_total",
	] {
		assert!(
			text.contains(&format!("{name} 1\n{name}{{domain=\"a.example\"}} 1\n")),
			"{name}: {text}"
		);
	}
	assert!(!text.contains("elsewhere"), "{text}");
	assert!(!text.contains("alias.example"), "{text}");
	// What the alerts read is the whole counter.
	assert_eq!(metrics.snapshot()["accepted"], 2);
}

#[test]
fn a_domain_that_a_reload_removes_is_no_label_any_more() {
	let metrics = Metrics::new();
	metrics.label_domains(&hosting_without_alias("[\"a.example\", \"b.example\"]"));
	metrics.count_under(Counted::Accepted, ["a.example"]);
	metrics.label_domains(&hosting_without_alias("[\"b.example\"]"));
	metrics.count_under(Counted::Accepted, ["a.example"]);
	metrics.count_under(Counted::Accepted, ["b.example"]);

	// The count a.example took before it left, and the one after, are both
	// in the sample without a label; the family still sums to the three.
	let text = metrics.render();
	assert!(text.contains("mail_messages_accepted_total 2\n"), "{text}");
	assert!(
		text.contains("mail_messages_accepted_total{domain=\"b.example\"} 1\n"),
		"{text}"
	);
	assert!(!text.contains("a.example"), "{text}");
}

#[tokio::test]
async fn mail_taken_over_smtp_is_counted_once_under_its_first_hosted_recipient() {
	let metrics = Arc::new(Metrics::new());
	metrics.label_domains(&hosting("[\"a.example\", \"b.example\"]", ""));
	let directory = DirectoryHandle::new(Directory::new(
		["a.example".to_string(), "b.example".to_string()],
		[
			("bob@a.example".to_string(), "bob".to_string()),
			("eve@b.example".to_string(), "eve".to_string()),
		],
	));
	let sink: Arc<dyn MessageSink> = Arc::new(MemorySink::new());
	let server = Server::new("mail.a.example", sink)
		.with_directory(directory)
		.with_metrics(metrics.clone());
	let (client, server_stream) = tokio::io::duplex(64 * 1024);
	let task = tokio::spawn(async move { server.handle(server_stream, None).await });
	let (mut read, mut write) = tokio::io::split(client);
	write
		.write_all(
			b"EHLO client.example.org\r\nMAIL FROM:<alice@elsewhere.example>\r\n\
			  RCPT TO:<bob@a.example>\r\n\
			  RCPT TO:<eve@b.example>\r\nDATA\r\nSubject: hi\r\n\r\nhello\r\n.\r\nQUIT\r\n",
		)
		.await
		.expect("write");
	write.shutdown().await.expect("shutdown");
	let mut output = Vec::new();
	read.read_to_end(&mut output).await.expect("read");
	task.await.expect("task").expect("session");

	let text = metrics.render();
	assert!(
		text.contains("mail_messages_accepted_total{domain=\"a.example\"} 1\n"),
		"{text}"
	);
	// Nothing is left without a label: the message was counted once.
	assert!(text.contains("mail_messages_accepted_total 0\n"), "{text}");
	assert!(!text.contains("b.example"), "{text}");
}

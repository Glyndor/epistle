//! The dns-01 journal: a record published by a run that stopped before its
//! withdrawal is withdrawn by the next start, from the zone it was published
//! in and with the value it was published with.

use super::*;
use crate::acme::challenge::fake_zone::{FakeZone, dns01};
use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use tracing_subscriber::layer::SubscriberExt;

const DOMAIN: &str = "mail.example.org";
const TOKEN: &str = "token-aaaa";

fn key() -> AccountKey {
	AccountKey::generate().expect("key").0
}

/// The one write of `verb` the provider saw, without its verb.
fn only(calls: &[String], verb: &str) -> String {
	let matching: Vec<&String> = calls.iter().filter(|call| call.starts_with(verb)).collect();
	assert_eq!(matching.len(), 1, "{verb} calls: {calls:?}");
	matching[0][verb.len()..].to_string()
}

fn journal_entries(path: &std::path::Path) -> usize {
	match std::fs::read(path) {
		Ok(bytes) => serde_json::from_slice::<Vec<serde_json::Value>>(&bytes)
			.expect("journal")
			.len(),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
		Err(error) => panic!("journal: {error}"),
	}
}

#[tokio::test]
async fn a_published_record_stays_in_the_journal_until_the_provider_removed_it() {
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	let provider = FakeZone::new(&["example.org"]);
	let responder = dns01(&provider).with_journal(path.clone());
	let key = key();

	responder
		.publish(DOMAIN, TOKEN, &key)
		.await
		.expect("publish");
	assert_eq!(journal_entries(&path), 1, "published and journaled");

	responder.withdraw(DOMAIN, TOKEN, &key).await;
	assert_eq!(provider.deletes().len(), 1);
	assert!(!path.exists(), "nothing is pending, so the journal is gone");
}

#[tokio::test]
async fn a_record_a_stopped_run_left_is_withdrawn_at_the_next_start() {
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	let first = FakeZone::new(&["example.org"]);
	// The first run publishes and stops without withdrawing, the way a
	// process killed in the middle of an order stops.
	dns01(&first)
		.with_journal(path.clone())
		.publish(DOMAIN, TOKEN, &key())
		.await
		.expect("publish");

	// The next run has a fresh process and a provider whose lookup fails:
	// the record is removed from the zone the journal names, with the value
	// the first run published, and the zone is not looked up again.
	let second = FakeZone::new(&["example.org"]);
	second.lookup_fails.store(true, Ordering::Relaxed);
	let restarted = dns01(&second).with_journal(path.clone());
	restarted.withdraw_pending().await;

	assert_eq!(
		only(&second.calls(), "delete "),
		only(&first.calls(), "upsert ")
	);
	assert!(!path.exists(), "the journal is empty after the withdrawal");
}

#[tokio::test]
async fn a_delete_that_failed_is_kept_for_the_next_start() {
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	let provider = FakeZone::new(&["example.org"]);
	let responder = dns01(&provider).with_journal(path.clone());
	let key = key();
	responder
		.publish(DOMAIN, TOKEN, &key)
		.await
		.expect("publish");

	provider.delete_fails.store(true, Ordering::Relaxed);
	responder.withdraw(DOMAIN, TOKEN, &key).await;
	assert_eq!(provider.deletes().len(), 1, "the delete was tried");
	assert_eq!(journal_entries(&path), 1, "and the record is still pending");

	let next = FakeZone::new(&["example.org"]);
	dns01(&next)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;
	assert_eq!(next.deletes().len(), 1);
	assert!(!path.exists());
}

#[tokio::test]
async fn a_journal_that_cannot_be_written_stops_the_publish_before_the_provider() {
	let dir = tempfile::tempdir().expect("directory");
	// The journal's directory is a file, so the journal cannot be written.
	std::fs::write(dir.path().join("acme"), b"not a directory").expect("file");
	let provider = FakeZone::new(&["example.org"]);
	let responder = dns01(&provider).with_journal(journal_path(dir.path()));

	let refused = responder.publish(DOMAIN, TOKEN, &key()).await;

	assert!(
		matches!(&refused, Err(AcmeError::Protocol(message)) if message.contains("journal")),
		"{refused:?}"
	);
	assert!(provider.calls().is_empty(), "calls: {:?}", provider.calls());
}

/// A journal with a pending record, written at `elsewhere` (a directory the
/// mail container writes, say).
async fn journal_elsewhere(elsewhere: &std::path::Path) -> std::path::PathBuf {
	let path = journal_path(elsewhere);
	dns01(&FakeZone::new(&["example.org"]))
		.with_journal(path.clone())
		.publish(DOMAIN, TOKEN, &key())
		.await
		.expect("publish");
	path
}

#[tokio::test]
async fn a_journal_with_a_second_name_or_reached_by_a_symlink_is_not_acted_on() {
	let elsewhere = tempfile::tempdir().expect("directory");
	let planted = journal_elsewhere(elsewhere.path()).await;
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	std::fs::create_dir_all(path.parent().expect("acme")).expect("acme");

	std::os::unix::fs::symlink(&planted, &path).expect("symlink");
	let provider = FakeZone::new(&["example.org"]);
	dns01(&provider)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;
	assert!(provider.calls().is_empty(), "calls: {:?}", provider.calls());

	assert!(!path.exists(), "the link is kept aside");
	std::fs::hard_link(&planted, &path).expect("hard link");
	let provider = FakeZone::new(&["example.org"]);
	dns01(&provider)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;
	assert!(provider.calls().is_empty(), "calls: {:?}", provider.calls());

	// The premise: the same journal under this name alone is acted on.
	let alone = tempfile::tempdir().expect("directory");
	std::fs::rename(journal_elsewhere(alone.path()).await, &path).expect("move");
	let provider = FakeZone::new(&["example.org"]);
	dns01(&provider)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;
	assert_eq!(provider.deletes().len(), 1, "calls: {:?}", provider.calls());
}

#[tokio::test]
async fn with_nothing_pending_the_start_asks_the_provider_nothing() {
	let dir = tempfile::tempdir().expect("directory");
	let provider = FakeZone::new(&["example.org"]);
	dns01(&provider)
		.with_journal(journal_path(dir.path()))
		.withdraw_pending()
		.await;
	assert!(provider.calls().is_empty(), "calls: {:?}", provider.calls());
	assert!(!journal_path(dir.path()).exists());
}

#[tokio::test]
async fn a_truncated_journal_is_kept_aside_and_does_not_stop_the_start() {
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	std::fs::create_dir_all(path.parent().expect("acme")).expect("acme");
	let truncated = br#"[{"domain":"mail.example.org","token":"token-a"#;
	std::fs::write(&path, truncated).expect("journal");
	let provider = FakeZone::new(&["example.org"]);
	let lines = Lines::default();
	let _guard =
		tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));

	// The start goes on with nothing to withdraw: the entries of a journal
	// that cannot be read are not guessed at, and the provider is not asked.
	dns01(&provider)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;

	assert!(provider.calls().is_empty(), "calls: {:?}", provider.calls());
	assert!(!path.exists(), "the unreadable journal is not in place");
	let kept = kept_aside(&path);
	assert_eq!(kept.len(), 1, "kept aside: {kept:?}");
	assert_eq!(
		std::fs::read(&kept[0]).expect("kept journal"),
		truncated.to_vec(),
		"the unreadable journal is preserved byte for byte"
	);
	assert!(
		lines.text().contains("it is kept aside"),
		"the warning must be emitted: {}",
		lines.text()
	);
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_never_answers_holds_the_start_for_one_bound_only() {
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	// Two records from a run that stopped before its withdrawal.
	let first = FakeZone::new(&["example.org"]);
	let responder = dns01(&first).with_journal(path.clone());
	responder
		.publish("a.example.org", "token-a", &key())
		.await
		.expect("publish");
	responder
		.publish("b.example.org", "token-b", &key())
		.await
		.expect("publish");
	assert_eq!(journal_entries(&path), 2, "both records are journaled");

	// The provider of the next start never answers a delete.
	let stalled = FakeZone::new(&["example.org"]);
	stalled.delete_stalls.store(true, Ordering::Relaxed);
	let started = tokio::time::Instant::now();
	dns01(&stalled)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;

	let held = started.elapsed();
	assert!(
		held <= PENDING_WITHDRAW_LIMIT,
		"the start waited {held:?}, more than one bound"
	);
	assert_eq!(
		journal_entries(&path),
		2,
		"neither record was removed, so both wait for the next start"
	);
}

/// The files kept aside next to the journal at `path`.
fn kept_aside(path: &std::path::Path) -> Vec<std::path::PathBuf> {
	let prefix = format!(
		"{}.unreadable-",
		path.file_name().expect("journal name").to_string_lossy()
	);
	std::fs::read_dir(path.parent().expect("acme"))
		.expect("acme")
		.map(|entry| entry.expect("entry").path())
		.filter(|kept| {
			kept.file_name()
				.is_some_and(|name| name.to_string_lossy().starts_with(prefix.as_str()))
		})
		.collect()
}

/// The log lines of a test, each as its fields, collected on the thread that
/// logs them.
#[derive(Clone, Default)]
struct Lines(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl Lines {
	fn text(&self) -> String {
		self.0.lock().expect("lines").join("\n")
	}
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
	fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
		let mut line = String::new();
		event.record(&mut FieldText(&mut line));
		self.0.lock().expect("lines").push(line);
	}
}

/// Writes each field of an event as `name=value`.
struct FieldText<'a>(&'a mut String);

impl tracing::field::Visit for FieldText<'_> {
	fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
		let _ = write!(self.0, "{}={value:?} ", field.name());
	}
}

#[tokio::test]
async fn a_record_of_a_domain_no_longer_configured_is_withdrawn_at_the_next_start() {
	let dir = tempfile::tempdir().expect("directory");
	let path = journal_path(dir.path());
	// The first run published for a name the configuration has since dropped.
	dns01(&FakeZone::new(&["example.org"]))
		.with_journal(path.clone())
		.publish("retired.example.org", TOKEN, &key())
		.await
		.expect("publish");

	// The record is ours and the journal names its zone, so the next start
	// removes it whether or not the name is still configured.
	let next = FakeZone::new(&["example.org"]);
	dns01(&next)
		.with_journal(path.clone())
		.withdraw_pending()
		.await;

	assert_eq!(next.deletes().len(), 1, "calls: {:?}", next.calls());
	assert!(!path.exists(), "the journal is empty after the withdrawal");
}

//! The gauges and histograms: names, types, what is left out and how often the
//! host is read.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use super::*;
use crate::smtp::session::AcceptedMessage;
use crate::storage::{FsSpool, RecipientState, RecipientStatus};

/// Long enough that a reading always ends within the wait.
const WAIT: Duration = Duration::from_secs(30);

fn queue(spool: &FsSpool, recipients: &[&str]) -> uuid::Uuid {
	spool
		.store(
			&AcceptedMessage {
				reverse_path: "alice@example.org".into(),
				recipients: recipients.iter().map(|to| (*to).to_string()).collect(),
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
		.expect("store")
}

fn attached(dir: &Path, data_dir: &Path, entries: usize) -> Metrics {
	let spool = FsSpool::open(dir).expect("spool");
	let metrics = Metrics::new();
	let host = Host::new(spool, data_dir.to_path_buf(), || {
		vec![("mail.example.org".to_string(), 2_000_000_000)]
	});
	metrics.attach_host(host.with_bounds(WAIT, entries));
	metrics
}

async fn read(metrics: &Metrics, at: Instant) -> String {
	metrics.host.get().expect("host").refresh(at).await;
	metrics.render()
}

#[tokio::test]
async fn every_gauge_is_rendered_with_its_type() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, &["a@remote.example", "b@remote.example"]);
	let held = queue(&spool, &["c@remote.example"]);
	spool
		.update_envelope(held, |envelope| envelope.hold(1))
		.expect("hold");
	let deferred = queue(&spool, &["d@remote.example"]);
	spool
		.update_envelope(deferred, |envelope| envelope.next_attempt = u64::MAX)
		.expect("defer");
	let metrics = attached(dir.path(), dir.path(), 100);

	let text = read(&metrics, Instant::now()).await;

	for name in [
		"mail_queue_messages",
		"mail_queue_recipients",
		"mail_queue_oldest_seconds",
		"mail_connections_active",
		"mail_tls_certificate_expiry_seconds",
		"mail_build_info",
		"mail_start_time_seconds",
	] {
		assert!(text.contains(&format!("# TYPE {name} gauge\n")), "{name}");
	}
	for line in [
		"mail_queue_messages{state=\"ready\"} 1\n",
		"mail_queue_messages{state=\"deferred\"} 1\n",
		"mail_queue_messages{state=\"held\"} 1\n",
		"mail_queue_recipients 4\n",
		"mail_tls_certificate_expiry_seconds{name=\"mail.example.org\"} 2000000000\n",
		"mail_connections_active{protocol=\"imap\"} ",
		"mail_queue_oldest_seconds ",
	] {
		assert!(text.contains(line), "{line}: {text}");
	}
	let version = env!("CARGO_PKG_VERSION");
	assert!(
		text.contains(&format!("mail_build_info{{version=\"{version}\"}} 1\n")),
		"{text}"
	);
	// The filesystem is measured on Unix only.
	if cfg!(unix) {
		assert!(
			text.contains("# TYPE mail_disk_free_bytes gauge\n"),
			"{text}"
		);
		assert!(
			text.contains("# TYPE mail_disk_size_bytes gauge\n"),
			"{text}"
		);
	}
}

#[tokio::test]
async fn what_cannot_be_read_has_no_series() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	// One entry reads: the count of it alone would not be that of the queue.
	queue(&spool, &["a@remote.example"]);
	let broken = dir
		.path()
		.join("spool")
		.join("new")
		.join(format!("{}.json", uuid::Uuid::now_v7()));
	std::fs::write(broken, b"not an envelope").expect("write");
	let metrics = attached(dir.path(), &dir.path().join("absent"), 100);

	let text = read(&metrics, Instant::now()).await;

	assert!(text.contains("mail_queue_oldest_seconds "), "{text}");
	for name in [
		"mail_queue_messages",
		"mail_queue_recipients",
		"mail_disk_free_bytes",
		"mail_disk_size_bytes",
	] {
		assert!(!text.contains(name), "{name}: {text}");
	}
	assert!(!Metrics::new().render().contains("mail_queue_"));
}

#[tokio::test]
async fn a_queue_past_the_budget_has_no_queue_series() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, &["a@remote.example"]);
	queue(&spool, &["b@remote.example"]);
	let metrics = attached(dir.path(), dir.path(), 1);

	let text = read(&metrics, Instant::now()).await;

	assert!(!text.contains("mail_queue_"), "{text}");
}

#[tokio::test]
async fn the_host_is_read_at_most_once_in_fifteen_seconds() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, &["a@remote.example"]);
	let metrics = attached(dir.path(), dir.path(), 100);
	let start = Instant::now();
	let text = read(&metrics, start).await;
	assert!(text.contains("mail_queue_recipients 1\n"), "{text}");

	queue(&spool, &["b@remote.example"]);
	let text = read(&metrics, start + Duration::from_secs(14)).await;
	assert!(text.contains("mail_queue_recipients 1\n"), "{text}");
	let text = read(&metrics, start + Duration::from_secs(15)).await;
	assert!(text.contains("mail_queue_recipients 2\n"), "{text}");
}

#[test]
fn delivery_durations_fill_cumulative_buckets() {
	let metrics = Metrics::new();
	metrics.delivered_after(Duration::from_secs(3));
	metrics.delivered_after(Duration::from_secs(1_000_000));

	let text = metrics.render();

	for line in [
		"# TYPE mail_delivery_duration_seconds histogram\n",
		"mail_delivery_duration_seconds_bucket{le=\"1\"} 0\n",
		"mail_delivery_duration_seconds_bucket{le=\"5\"} 1\n",
		"mail_delivery_duration_seconds_bucket{le=\"432000\"} 1\n",
		"mail_delivery_duration_seconds_bucket{le=\"+Inf\"} 2\n",
		"mail_delivery_duration_seconds_sum 1000003\n",
		"mail_delivery_duration_seconds_count 2\n",
	] {
		assert!(text.contains(line), "{line}: {text}");
	}
}

/// The value of the series that starts with `series`.
fn value(text: &str, series: &str) -> u64 {
	text.lines()
		.find_map(|line| line.strip_prefix(series))
		.expect(series)
		.trim()
		.parse()
		.expect("number")
}

#[test]
fn a_connection_is_counted_while_open_and_timed_when_it_ends() {
	const ACTIVE: &str = "mail_connections_active{protocol=\"managesieve\"}";
	const COUNT: &str = "mail_session_duration_seconds_count{protocol=\"managesieve\"}";
	let metrics = Metrics::new();
	let before = value(&metrics.render(), COUNT);
	let connection = open(Protocol::ManageSieve);
	assert!(value(&metrics.render(), ACTIVE) >= 1);
	drop(connection);

	let text = metrics.render();

	// Other tests of the process serve connections too: the count only grows.
	assert!(value(&text, COUNT) > before, "{text}");
	assert!(
		text.contains("# TYPE mail_session_duration_seconds histogram\n"),
		"{text}"
	);
}

/// Serving each protocol to see its guard would take a server per protocol;
/// the accept loops are read instead.
#[test]
fn every_accept_loop_counts_its_connections() {
	for (name, source) in [
		("smtp", include_str!("../../smtp/server/mod.rs")),
		("imap", include_str!("../../imap/server/accept.rs")),
		("pop3", include_str!("../../pop3/server/mod.rs")),
		(
			"managesieve",
			include_str!("../../managesieve/server/mod.rs"),
		),
		("http", include_str!("../../net/http_serve/mod.rs")),
		("autoconfigs", include_str!("../../autodiscovery/https.rs")),
		("mta-sts", include_str!("../../mtasts/server/mod.rs")),
	] {
		assert!(source.contains("crate::metrics::open("), "{name}");
	}
}

/// The envelopes written before encryption was turned on are counted, and left
/// as they are.
#[tokio::test]
async fn a_reading_does_not_rewrite_a_plaintext_envelope() {
	let dir = tempfile::tempdir().expect("tempdir");
	let plain = FsSpool::open(dir.path()).expect("spool");
	let id = queue(&plain, &["a@remote.example"]);
	let file = dir.path().join(format!("spool/new/{id}.json"));
	let before = std::fs::read(&file).expect("envelope");
	let key = crate::test_support::fixtures::bytes::<32>();
	let crypto = crate::storage::MessageCrypto::for_test(&key);
	let spool = FsSpool::open_with_crypto(dir.path(), crypto).expect("spool");
	let metrics = Metrics::new();
	let host = Host::new(spool, dir.path().to_path_buf(), Vec::new);
	metrics.attach_host(host.with_bounds(WAIT, 100));

	let text = read(&metrics, Instant::now()).await;

	assert!(text.contains("mail_queue_recipients 1\n"), "{text}");
	assert_eq!(std::fs::read(&file).expect("envelope"), before);
}

#[tokio::test]
async fn a_listing_past_its_deadline_gives_no_queue_series() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, &["a@remote.example"]);
	let metrics = Metrics::new();
	let host = Host::new(spool, dir.path().to_path_buf(), Vec::new);
	metrics.attach_host(host.with_bounds(WAIT, 100).with_walk(Duration::ZERO));

	let text = read(&metrics, Instant::now()).await;

	assert!(!text.contains("mail_queue_"), "{text}");
}

#[tokio::test]
async fn a_queue_of_exactly_the_budget_is_counted_whole() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, &["a@remote.example"]);
	queue(&spool, &["b@remote.example"]);
	let metrics = attached(dir.path(), dir.path(), 2);

	let text = read(&metrics, Instant::now()).await;

	assert!(text.contains("mail_queue_recipients 2\n"), "{text}");
}

/// Kept for a report or an outcome still owed, it waits for no delivery.
#[tokio::test]
async fn an_entry_with_no_recipient_pending_is_in_no_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	let id = queue(&spool, &["a@remote.example"]);
	spool
		.update_envelope(id, |envelope| {
			let failed = RecipientState {
				status: RecipientStatus::Failed,
				..RecipientState::default()
			};
			envelope
				.recipient_state
				.insert("a@remote.example".into(), failed);
		})
		.expect("fail");
	let metrics = attached(dir.path(), dir.path(), 100);

	let text = read(&metrics, Instant::now()).await;

	for state in ["ready", "deferred", "held"] {
		let line = format!("mail_queue_messages{{state=\"{state}\"}} 0\n");
		assert!(text.contains(&line), "{line}: {text}");
	}
	assert!(text.contains("mail_queue_recipients 0\n"), "{text}");
}

/// The hold a removal left behind is not one somebody placed.
#[tokio::test]
async fn an_entry_a_removal_holds_is_not_counted_as_held() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	let id = queue(&spool, &["a@remote.example"]);
	spool
		.update_envelope(id, |envelope| {
			envelope.hold(1);
			envelope.held_for_removal = true;
		})
		.expect("hold for removal");
	let metrics = attached(dir.path(), dir.path(), 100);

	let text = read(&metrics, Instant::now()).await;

	assert!(
		text.contains("mail_queue_messages{state=\"held\"} 0\n"),
		"{text}"
	);
}

/// Two scrapes start one reading and are both answered while it still runs,
/// and so is a later one that would be due.
#[tokio::test]
async fn scrapes_during_a_reading_start_no_second_one() {
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::{Arc, Mutex, mpsc};

	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	let readings = Arc::new(AtomicUsize::new(0));
	let counter = Arc::clone(&readings);
	let (release, held) = mpsc::channel::<()>();
	let held = Mutex::new(held);
	// Called once per reading; it holds the reading until `release` is dropped.
	let host = Host::new(spool, dir.path().to_path_buf(), move || {
		counter.fetch_add(1, Ordering::SeqCst);
		let _ = held.lock().expect("held").recv();
		Vec::new()
	});
	let metrics = Metrics::new();
	metrics.attach_host(host.with_bounds(Duration::ZERO, 100));
	let host = metrics.host.get().expect("host");
	let start = Instant::now();

	tokio::join!(host.refresh(start), host.refresh(start));
	host.refresh(start + Duration::from_secs(15)).await;

	assert!(!metrics.render().contains("mail_queue_"));
	drop(release);
	// Waits for the reading in progress: not due, so none is started.
	let mut done = host.cache().done.clone().expect("reading");
	let _ = done.changed().await;
	assert_eq!(readings.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_reading_older_than_five_minutes_gives_no_series() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, &["a@remote.example"]);
	let metrics = attached(dir.path(), dir.path(), 100);
	let past = Instant::now()
		.checked_sub(Duration::from_secs(301))
		.expect("a clock this old");

	let text = read(&metrics, past).await;

	for name in ["mail_queue_", "mail_disk_", "mail_tls_"] {
		assert!(!text.contains(name), "{name}: {text}");
	}
}

#[test]
fn a_duration_on_a_bound_and_the_longest_one_fall_in_their_buckets() {
	let metrics = Metrics::new();
	metrics.delivered_after(Duration::from_secs(5));
	metrics.delivered_after(Duration::MAX);

	let text = metrics.render();

	for line in [
		"mail_delivery_duration_seconds_bucket{le=\"1\"} 0\n",
		"mail_delivery_duration_seconds_bucket{le=\"5\"} 1\n",
		"mail_delivery_duration_seconds_bucket{le=\"432000\"} 1\n",
		"mail_delivery_duration_seconds_bucket{le=\"+Inf\"} 2\n",
		"mail_delivery_duration_seconds_count 2\n",
	] {
		assert!(text.contains(line), "{line}: {text}");
	}
}

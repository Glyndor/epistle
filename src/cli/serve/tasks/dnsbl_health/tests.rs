//! A round of the probe: the paused set, the counter, the restart and what
//! the webhook is told.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing_subscriber::layer::SubscriberExt;

use super::*;
use crate::dnsbl::health::Test;
use crate::spf::DnsFailure;

type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

const KEYED: &str = "secretkey.zen.dq.spamhaus.net";

/// Lists the test address of every zone, and everything under the keyed one.
struct Dns;

impl DnsLookup for Dns {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, name: &str) -> Fut<'_, Vec<IpAddr>> {
		let listed = name.starts_with("2.0.0.127.") || name.ends_with(KEYED);
		Box::pin(async move {
			Ok(if listed {
				vec!["127.0.0.2".parse().expect("ip")]
			} else {
				Vec::new()
			})
		})
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// Answers like `Dns`, except that the keyed list can be made to work again.
#[derive(Default)]
struct Switch {
	healthy: AtomicBool,
}

impl DnsLookup for Switch {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, name: &str) -> Fut<'_, Vec<IpAddr>> {
		static DNS: Dns = Dns;
		if self.healthy.load(Ordering::SeqCst) && name == format!("1.0.0.127.{KEYED}") {
			return Box::pin(async { Ok(Vec::new()) });
		}
		DNS.addresses(name)
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// Close the writer and wait until the state it still holds is saved.
async fn flush(writer: watch::Sender<State>, task: JoinHandle<()>) {
	drop(writer);
	task.await.expect("the writer ends");
}

fn sinks(dir: &std::path::Path) -> Sinks {
	Sinks {
		pause: true,
		data_dir: dir.to_path_buf(),
		paused: Paused::default(),
		metrics: Arc::new(Metrics::new()),
		webhook: None,
	}
}

fn targets() -> Vec<Target> {
	[KEYED, "bl.example"]
		.into_iter()
		.map(|zone| Target {
			zone: zone.into(),
			test: Test::Ip,
		})
		.collect()
}

#[tokio::test]
async fn a_dead_list_is_paused_counted_once_and_still_paused_after_a_restart() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = sinks(dir.path());
	let (writer, task) = spawn_writer(production_save(dir.path().to_path_buf()));
	let mut state = restore(&first, &targets());
	round(&targets(), &Dns, &mut state, &first, &writer).await;
	round(&targets(), &Dns, &mut state, &first, &writer).await;
	flush(writer, task).await;
	assert!(first.paused.contains(Test::Ip, KEYED));
	assert!(!first.paused.contains(Test::Ip, "bl.example"));
	assert_eq!(first.metrics.snapshot()["dnsbl_zone_paused"], 1);
	let second = sinks(dir.path());
	restore(&second, &targets());
	assert!(second.paused.contains(Test::Ip, KEYED));
}

/// A failed keyed probe, a pause and a resume leave log lines that name the
/// list by its public label only, never by its key.
#[tokio::test]
async fn the_log_names_a_keyed_zone_by_its_public_label_only() {
	crate::cli::trace::capture::keep_callsites_live();
	let capture = crate::cli::trace::capture::Capture::default();
	let events = capture.events.clone();
	let _guard =
		tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
	let dir = tempfile::tempdir().expect("tempdir");
	let made = sinks(dir.path());
	let (writer, task) = spawn_writer(production_save(dir.path().to_path_buf()));
	let mut state = restore(&made, &targets());
	round(&targets(), &Dns, &mut state, &made, &writer).await;
	flush(writer, task).await;
	for paused in [true, false] {
		let change = Change {
			zone: KEYED.into(),
			test: Test::Ip,
			state: Verdict::ListsEverything,
			paused,
		};
		announce(&change, &made);
	}
	let logged = events
		.lock()
		.expect("events")
		.iter()
		.flat_map(|event| event.fields.values().cloned())
		.collect::<Vec<_>>()
		.join("\n");
	assert!(logged.contains("spamhaus.net"), "{logged}");
	assert!(!logged.contains("secretkey"), "{logged}");
}

#[test]
fn the_webhook_events_never_carry_the_key_of_a_zone() {
	for paused in [true, false] {
		let change = Change {
			zone: KEYED.into(),
			test: Test::Ip,
			state: Verdict::ListsEverything,
			paused,
		};
		let body = serde_json::to_string(&event(&change)).expect("json");
		assert!(body.contains("spamhaus.net"), "{body}");
		assert!(!body.contains("secretkey"), "{body}");
		let name = if paused {
			"dnsbl_zone_paused"
		} else {
			"dnsbl_zone_resumed"
		};
		assert!(body.contains(name), "{body}");
	}
}

/// A save that announces its start, holds until the test releases it and then
/// records the state. Once the release sender is dropped nothing holds.
fn held_save(
	started: std::sync::mpsc::Sender<()>,
	release: std::sync::mpsc::Receiver<()>,
	saved: Arc<Mutex<Vec<State>>>,
) -> Save {
	let release = Mutex::new(release);
	Arc::new(move |state: &State| {
		let _ = started.send(());
		let _ = release.lock().expect("release").recv();
		saved.lock().expect("saved").push(state.clone());
		Ok(())
	})
}

/// While a save is blocked the rounds go on, pausing and resuming. Saves do
/// not overlap, and the newest state is the one saved after the release.
#[tokio::test]
async fn a_blocked_save_does_not_stop_the_rounds_and_the_newest_state_is_saved() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (started_tx, started_rx) = std::sync::mpsc::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel();
	let saved = Arc::new(Mutex::new(Vec::new()));
	let (writer, task) = spawn_writer(held_save(started_tx, release_rx, Arc::clone(&saved)));
	let made = sinks(dir.path());
	let mut state = restore(&made, &targets());
	let dns = Switch::default();
	round(&targets(), &dns, &mut state, &made, &writer).await;
	let started_rx = tokio::task::spawn_blocking(move || started_rx.recv().map(|()| started_rx))
		.await
		.expect("join")
		.expect("the save started");
	assert!(made.paused.contains(Test::Ip, KEYED));
	dns.healthy.store(true, Ordering::SeqCst);
	round(&targets(), &dns, &mut state, &made, &writer).await;
	round(&targets(), &dns, &mut state, &made, &writer).await;
	assert!(!made.paused.contains(Test::Ip, KEYED), "resumed");
	dns.healthy.store(false, Ordering::SeqCst);
	round(&targets(), &dns, &mut state, &made, &writer).await;
	assert!(made.paused.contains(Test::Ip, KEYED), "paused again");
	assert_eq!(made.metrics.snapshot()["dnsbl_zone_paused"], 2);
	assert!(started_rx.try_recv().is_err(), "no second save meanwhile");
	assert!(saved.lock().expect("saved").is_empty());
	drop(release_tx);
	flush(writer, task).await;
	let saved = saved.lock().expect("saved");
	assert_eq!(saved.len(), 2);
	assert_eq!(saved.last(), Some(&state));
}

/// The checks as `spawn_probe` leaves them: the probe holds the sender.
fn running(writer: watch::Sender<State>, task: JoinHandle<()>) -> RunningChecks {
	RunningChecks {
		probe: tokio::spawn(async move {
			let _writer = writer;
			std::future::pending::<()>().await;
		}),
		writer: task,
	}
}

#[tokio::test]
async fn shutdown_drains_the_latest_queued_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (started_tx, started_rx) = std::sync::mpsc::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel();
	let held = held_save(started_tx, release_rx, Arc::default());
	let disk = production_save(dir.path().to_path_buf());
	let (writer, task) = spawn_writer(Arc::new(move |state: &State| {
		held(state)?;
		disk(state)
	}));
	writer.send(State::default()).expect("older state");
	tokio::task::spawn_blocking(move || started_rx.recv())
		.await
		.expect("join")
		.expect("the save started");
	let made = sinks(dir.path());
	let mut newer = restore(&made, &targets());
	round(&targets(), &Dns, &mut newer, &made, &writer).await;
	assert_ne!(newer, State::default());

	let stop = tokio::spawn(running(writer, task).stop());
	tokio::time::sleep(Duration::from_millis(50)).await;
	assert!(!stop.is_finished(), "stopped with a state still to save");
	drop(release_tx);
	stop.await.expect("stop");
	assert_eq!(health::load(dir.path()).expect("load"), Some(newer));
}

#[tokio::test(start_paused = true)]
async fn a_save_that_never_returns_delays_the_stop_by_five_seconds_at_most() {
	crate::cli::trace::capture::keep_callsites_live();
	let capture = crate::cli::trace::capture::Capture::default();
	let events = capture.events.clone();
	let _guard =
		tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
	let (started_tx, _started_rx) = std::sync::mpsc::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel();
	let (writer, task) = spawn_writer(held_save(started_tx, release_rx, Arc::default()));
	writer.send(State::default()).expect("state");

	let before = tokio::time::Instant::now();
	running(writer, task).stop().await;
	let waited = before.elapsed();
	drop(release_tx);

	assert!(waited >= Duration::from_secs(5), "{waited:?}");
	assert!(waited < Duration::from_secs(6), "{waited:?}");
	let warnings = events
		.lock()
		.expect("events")
		.iter()
		.flat_map(|event| event.fields.values().cloned())
		.filter(|value| value.contains("still being saved"))
		.count();
	assert_eq!(warnings, 1);
}

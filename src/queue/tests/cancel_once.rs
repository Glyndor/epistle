//! A cancel made by a command posts its webhook events together and waits
//! for them: each event gets one attempt, at most eight are in flight, every
//! event is counted, and a caller whose runtime ends right after the cancel
//! still gets its events posted and counted.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::directory_store::AccountId;
use crate::smtp::session::AcceptedMessage;
use crate::storage::{FsSpool, StoreOptions};
use crate::webhook::Webhook;

/// What a test receiver saw: the requests in flight and their peak.
#[derive(Default)]
struct Seen {
	in_flight: AtomicUsize,
	peak: AtomicUsize,
	posts: AtomicUsize,
}

/// A receiver that answers `204` after `answer_after`, or never answers when
/// `None`. It runs on `runtime`, which the test keeps alive.
fn receiver(
	runtime: &tokio::runtime::Runtime,
	answer_after: Option<Duration>,
) -> (String, Arc<Seen>) {
	let seen = Arc::new(Seen::default());
	let state = Arc::clone(&seen);
	let app = axum::Router::new().route(
		"/hook",
		axum::routing::post(move || {
			let state = Arc::clone(&state);
			async move {
				state.posts.fetch_add(1, Ordering::SeqCst);
				let now = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
				state.peak.fetch_max(now, Ordering::SeqCst);
				match answer_after {
					Some(wait) => tokio::time::sleep(wait).await,
					None => std::future::pending::<()>().await,
				}
				state.in_flight.fetch_sub(1, Ordering::SeqCst);
				axum::http::StatusCode::NO_CONTENT
			}
		}),
	);
	(serve(runtime, app), seen)
}

/// A receiver that answers the first `answered` requests with `204` at once,
/// and never answers the ones after them. It runs on `runtime`.
fn receiver_answering_first(
	runtime: &tokio::runtime::Runtime,
	answered: usize,
) -> (String, Arc<Seen>) {
	let seen = Arc::new(Seen::default());
	let state = Arc::clone(&seen);
	let app = axum::Router::new().route(
		"/hook",
		axum::routing::post(move || {
			let state = Arc::clone(&state);
			async move {
				let arrival = state.posts.fetch_add(1, Ordering::SeqCst);
				if arrival < answered {
					axum::http::StatusCode::NO_CONTENT
				} else {
					std::future::pending::<axum::http::StatusCode>().await
				}
			}
		}),
	);
	(serve(runtime, app), seen)
}

/// Serve `app` on a free local port, on `runtime`, and return its hook URL.
fn serve(runtime: &tokio::runtime::Runtime, app: axum::Router) -> String {
	runtime.block_on(async {
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
			.await
			.expect("bind");
		let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
		tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
		url
	})
}

/// Store one message to `recipients` and return its id.
fn queue_message(spool: &FsSpool, recipients: Vec<String>) -> uuid::Uuid {
	let id = uuid::Uuid::now_v7();
	spool
		.store_stamped(
			&AcceptedMessage {
				reverse_path: "alice@sender.example".into(),
				recipients,
				data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			id,
			&StoreOptions {
				account: Some("cancel-once-alice"),
				extra: &BTreeMap::new(),
				owner: None,
				class: crate::evidence::MailClass::Personal,
				evidence: None,
				retain_days: 0,
			},
			None,
		)
		.expect("store");
	id
}

fn remove_with(
	spool: &FsSpool,
	data_dir: &std::path::Path,
	id: uuid::Uuid,
	webhook: &Arc<Webhook>,
) {
	crate::queue::cancel::remove(
		spool,
		&crate::evidence::service::root_of(data_dir),
		data_dir,
		30,
		id,
		1_700_000_000,
		Some(webhook),
	)
	.expect("cancel");
}

#[test]
fn a_cancel_without_a_runtime_counts_a_refused_webhook_post_when_it_returns() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let id = queue_message(&spool, vec!["bob@remote.example".into()]);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	// Nothing listens on port 1: the connection is refused, which a retry
	// could cure, so only the one attempt the command makes can count it.
	let webhook = Arc::new(
		Webhook::new_allowing_private("http://127.0.0.1:1/hook", None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	remove_with(&spool, dir.path(), id, &webhook);
	assert!(
		metrics.render().contains("mail_webhook_failed_total 1\n"),
		"{}",
		metrics.render()
	);
}

#[test]
fn twenty_recipients_are_posted_at_most_eight_at_a_time_and_all_twenty_arrive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let recipients = (0..20).map(|i| format!("r{i}@remote.example")).collect();
	let id = queue_message(&spool, recipients);
	// The receiver answers after a while, so the posts overlap.
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, Some(Duration::from_millis(100)));
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	remove_with(&spool, dir.path(), id, &webhook);
	assert_eq!(seen.posts.load(Ordering::SeqCst), 20, "posts received");
	let peak = seen.peak.load(Ordering::SeqCst);
	assert!(peak <= 8, "{peak} requests were in flight at once");
	assert!(peak > 1, "the posts did not overlap: peak {peak}");
	assert!(
		metrics.render().contains("mail_webhook_sent_total 20\n"),
		"{}",
		metrics.render()
	);
}

#[test]
fn a_receiver_that_never_answers_counts_every_event_as_failed_and_the_cancel_ends() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let id = queue_message(
		&spool,
		vec!["a@remote.example".into(), "b@remote.example".into()],
	);
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, None);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	// The command's deadline is a minute; this test passes one second, so the
	// deadline path ends the wait, and the two events not finished by then
	// are counted as failed. No retry is started.
	let started = std::time::Instant::now();
	crate::queue::cancel::remove_bounded(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 30),
		id,
		1_700_000_000,
		Some(&webhook),
		crate::queue::cancel::Bounds {
			in_flight: 8,
			deadline: Duration::from_secs(1),
		},
	)
	.expect("cancel");
	assert!(
		started.elapsed() < Duration::from_secs(10),
		"the wait did not end at the deadline: {:?}",
		started.elapsed()
	);
	assert_eq!(seen.posts.load(Ordering::SeqCst), 2, "one POST each");
	assert!(
		metrics.render().contains("mail_webhook_failed_total 2\n"),
		"{}",
		metrics.render()
	);
}

#[test]
fn a_cancel_from_a_caller_whose_runtime_ends_right_after_it_still_posts_and_counts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let id = queue_message(&spool, vec!["bob@remote.example".into()]);
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, Some(Duration::from_millis(10)));
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let caller = tokio::runtime::Runtime::new().expect("caller runtime");
	caller.block_on(async { remove_with(&spool, dir.path(), id, &webhook) });
	drop(caller);
	assert_eq!(seen.posts.load(Ordering::SeqCst), 1, "the event was posted");
	assert!(
		metrics.render().contains("mail_webhook_sent_total 1\n"),
		"{}",
		metrics.render()
	);
}

#[test]
fn a_refused_cancel_posts_nothing_and_leaves_the_entry_queued() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let id = queue_message(&spool, vec!["bob@remote.example".into()]);
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, Some(Duration::ZERO));
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let refused = crate::queue::cancel::remove_if(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 30),
		id,
		1_700_000_000,
		Some(&webhook),
		|_| Err(std::io::Error::other("not allowed")),
	);
	assert!(refused.is_err());
	assert!(spool.load(id).is_ok(), "the entry is still queued");
	std::thread::sleep(Duration::from_millis(250));
	assert_eq!(seen.posts.load(Ordering::SeqCst), 0, "posts received");
	let rendered = metrics.render();
	assert!(
		rendered.contains("mail_webhook_sent_total 0\n"),
		"{rendered}"
	);
	assert!(
		rendered.contains("mail_webhook_failed_total 0\n"),
		"{rendered}"
	);
}

#[test]
fn a_deadline_counts_only_the_events_still_unanswered_as_failed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let recipients = (0..5).map(|i| format!("r{i}@remote.example")).collect();
	let id = queue_message(&spool, recipients);
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, _seen) = receiver_answering_first(&server, 2);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	crate::queue::cancel::remove_bounded(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 30),
		id,
		1_700_000_000,
		Some(&webhook),
		crate::queue::cancel::Bounds {
			in_flight: 8,
			deadline: Duration::from_secs(1),
		},
	)
	.expect("cancel");
	let rendered = metrics.render();
	assert!(
		rendered.contains("mail_webhook_sent_total 2\n"),
		"{rendered}"
	);
	assert!(
		rendered.contains("mail_webhook_failed_total 3\n"),
		"{rendered}"
	);
}

#[test]
fn one_event_in_flight_at_a_time_posts_the_events_one_after_another() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let recipients = (0..3).map(|i| format!("r{i}@remote.example")).collect();
	let id = queue_message(&spool, recipients);
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, Some(Duration::from_millis(50)));
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	crate::queue::cancel::remove_bounded(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 30),
		id,
		1_700_000_000,
		Some(&webhook),
		crate::queue::cancel::Bounds {
			in_flight: 1,
			deadline: Duration::from_secs(60),
		},
	)
	.expect("cancel");
	assert_eq!(seen.posts.load(Ordering::SeqCst), 3, "posts received");
	assert_eq!(
		seen.peak.load(Ordering::SeqCst),
		1,
		"requests in flight at once"
	);
	assert!(
		metrics.render().contains("mail_webhook_sent_total 3\n"),
		"{}",
		metrics.render()
	);
}

#[test]
fn with_the_delivery_log_off_a_cancel_posts_no_event_and_removes_the_entry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let id = queue_message(
		&spool,
		vec!["a@remote.example".into(), "b@remote.example".into()],
	);
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, Some(Duration::ZERO));
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	// Zero retention days switches the delivery log off.
	crate::queue::cancel::remove_bounded(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 0),
		id,
		1_700_000_000,
		Some(&webhook),
		crate::queue::cancel::Bounds {
			in_flight: 8,
			deadline: Duration::from_secs(1),
		},
	)
	.expect("cancel");
	assert!(spool.load(id).is_err(), "the entry is removed");
	assert_eq!(seen.posts.load(Ordering::SeqCst), 0, "posts received");
	let rendered = metrics.render();
	assert!(
		rendered.contains("mail_webhook_sent_total 0\n"),
		"{rendered}"
	);
	assert!(
		rendered.contains("mail_webhook_failed_total 0\n"),
		"{rendered}"
	);
}

/// Cancel an entry with `recipients` pending recipients the way the server
/// does, from a task of `runtime`.
fn cancel_on(
	runtime: &tokio::runtime::Runtime,
	recipients: usize,
	webhook: &Arc<Webhook>,
) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("cancel-once-alice", AccountId::new());
	let recipients = (0..recipients)
		.map(|i| format!("r{i}@remote.example"))
		.collect();
	let id = queue_message(&spool, recipients);
	runtime.block_on(async {
		crate::queue::cancel::remove_if(
			&spool,
			&crate::evidence::service::root_of(dir.path()),
			(dir.path(), 30),
			id,
			1_700_000_000,
			Some(webhook),
			|_| Ok(()),
		)
		.expect("cancel");
	});
	dir
}

#[test]
fn a_cancel_by_the_server_posts_at_most_eight_events_at_a_time() {
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, seen) = receiver(&server, Some(Duration::from_millis(200)));
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let caller = tokio::runtime::Runtime::new().expect("caller runtime");
	let _dir = cancel_on(&caller, 30, &webhook);
	caller.block_on(async {
		let all = async {
			while !metrics.render().contains("mail_webhook_sent_total 30\n") {
				tokio::time::sleep(Duration::from_millis(20)).await;
			}
		};
		tokio::time::timeout(Duration::from_secs(30), all)
			.await
			.expect("every event posted");
	});
	assert_eq!(seen.posts.load(Ordering::SeqCst), 30, "posts received");
	let peak = seen.peak.load(Ordering::SeqCst);
	assert!(peak <= 8, "{peak} requests were in flight at once");
}

#[test]
fn a_runtime_that_ends_counts_the_events_of_a_server_cancel_as_failed() {
	let server = tokio::runtime::Runtime::new().expect("server runtime");
	let (url, _seen) = receiver(&server, None);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let caller = tokio::runtime::Runtime::new().expect("caller runtime");
	let _dir = cancel_on(&caller, 30, &webhook);
	drop(caller);
	assert!(
		metrics.render().contains("mail_webhook_failed_total 30\n"),
		"{}",
		metrics.render()
	);
}

#[test]
fn a_posting_polled_as_its_runtime_closes_counts_every_event_as_failed() {
	// A server that stops while a worker is polling the posting: what it
	// spawns from then on is cancelled at once.
	let closed = tokio::runtime::Runtime::new().expect("runtime");
	let handle = closed.handle().clone();
	drop(closed);
	let _inside = handle.enter();
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private("http://127.0.0.1:9/hook", None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let postings = (0..30)
		.map(|i| {
			let event = crate::webhook::WebhookEvent::Canceled {
				spool_id: uuid::Uuid::now_v7(),
				recipient: format!("r{i}@remote.example"),
				extra: BTreeMap::new(),
			};
			(None, event)
		})
		.collect();
	let bounds = crate::queue::cancel::Bounds {
		in_flight: 8,
		deadline: Duration::from_secs(60),
	};
	let mut posting = std::pin::pin!(crate::queue::cancel::post_in_turns(
		webhook, postings, bounds
	));
	let mut context = std::task::Context::from_waker(std::task::Waker::noop());
	assert!(
		posting.as_mut().poll(&mut context).is_ready(),
		"nothing is left to wait for"
	);
	let rendered = metrics.render();
	assert!(
		rendered.contains("mail_webhook_failed_total 30\n"),
		"{rendered}"
	);
}

//! The admission of first attempts: an event that finds no place is dropped
//! and counted, a full endpoint takes nothing from the others, and the events
//! of a removal wait for their turn.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::receiver::webhook_receiver;
use super::support::{bodies, settle, signed_receiver, tenant_config};
use super::tenants::alpha_twice;
use super::*;
use crate::directory_store::AccountId;
use crate::smtp::session::AcceptedMessage;
use crate::storage::{FsSpool, StoreOptions};
use crate::test_support::fixtures::fresh_secret;
use crate::webhook::admission::{MAX_FIRST_ATTEMPTS, MAX_FIRST_ATTEMPTS_PER_ENDPOINT};

fn event() -> WebhookEvent {
	WebhookEvent::Test {
		message: TEST_MESSAGE.into(),
	}
}

#[tokio::test]
async fn a_full_endpoint_drops_its_event_and_leaves_the_others_their_places() {
	let (server_url, server_seen) = webhook_receiver().await;
	let (tenant_url, tenant_seen) = webhook_receiver().await;
	let config = tenant_config(
		Some((&server_url, "server-secret")),
		Some((&tenant_url, "tenant-secret")),
		None,
	);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = crate::webhook::from_config(&config)
		.expect("poster")
		.with_metrics(metrics.clone());
	let endpoint = webhook.tenants["a.example"][0].clone();
	let held: Vec<_> = (0..MAX_FIRST_ATTEMPTS_PER_ENDPOINT)
		.map(|_| endpoint.first.take().expect("place"))
		.collect();

	webhook.notify_for(Some("a.example"), &event()).await;
	webhook.notify_for(None, &event()).await;

	assert!(tenant_seen.lock().expect("seen").is_empty());
	assert_eq!(server_seen.lock().expect("seen").len(), 1);
	settle(|| metrics.render().contains("mail_webhook_failed_total 1\n")).await;

	// The places come back, and each attempt gives its own back.
	drop(held);
	webhook.notify_for(Some("a.example"), &event()).await;
	assert_eq!(tenant_seen.lock().expect("seen").len(), 1);
	assert_eq!(
		endpoint.first.endpoint.available_permits(),
		MAX_FIRST_ATTEMPTS_PER_ENDPOINT
	);
}

#[tokio::test]
async fn a_full_process_drops_the_event_and_counts_it() {
	let (url, seen) = webhook_receiver().await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let mut webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_metrics(metrics.clone());
	// A bound of its own: the one of the process is shared with other tests.
	let endpoint = webhook.default.as_mut().and_then(Arc::get_mut);
	endpoint.expect("endpoint").first.process = Arc::new(tokio::sync::Semaphore::new(0));

	webhook.notify(&event()).await;
	assert!(seen.lock().expect("seen").is_empty());
	settle(|| metrics.render().contains("mail_webhook_failed_total 1\n")).await;
	let endpoint = webhook.default.as_ref().expect("endpoint");
	let free = endpoint.first.endpoint.available_permits();
	assert_eq!(
		free, MAX_FIRST_ATTEMPTS_PER_ENDPOINT,
		"the place is given back"
	);
}

/// Store one message to `recipients` recipients and return its id.
fn queue_message(spool: &FsSpool, recipients: usize) -> uuid::Uuid {
	let id = uuid::Uuid::now_v7();
	spool
		.store_stamped(
			&AcceptedMessage {
				reverse_path: "alice@sender.example".into(),
				recipients: (0..recipients)
					.map(|i| format!("r{i}@remote.example"))
					.collect(),
				data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			id,
			&StoreOptions {
				account: Some("removal-bound-alice"),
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

#[tokio::test]
async fn removing_an_entry_posts_every_event_and_leaves_places_for_the_others() {
	let in_flight = Arc::new(AtomicUsize::new(0));
	let peak = Arc::new(AtomicUsize::new(0));
	let posts = Arc::new(AtomicUsize::new(0));
	let seen = (in_flight, Arc::clone(&peak), Arc::clone(&posts));
	let app = axum::Router::new().route(
		"/hook",
		axum::routing::post(move || {
			let (in_flight, peak, posts) = seen.clone();
			async move {
				posts.fetch_add(1, Ordering::SeqCst);
				peak.fetch_max(
					in_flight.fetch_add(1, Ordering::SeqCst) + 1,
					Ordering::SeqCst,
				);
				tokio::time::sleep(Duration::from_millis(20)).await;
				in_flight.fetch_sub(1, Ordering::SeqCst);
				axum::http::StatusCode::NO_CONTENT
			}
		}),
	);
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
	tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	crate::log_id::set_for_tests("removal-bound-alice", AccountId::new());
	let id = queue_message(&spool, 200);

	crate::queue::cancel::remove_if(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 30),
		id,
		1_700_000_000,
		Some(&webhook),
		|_| Ok(()),
	)
	.expect("cancel");

	// An event that arrives while the removal is posting finds a place.
	webhook.notify(&event()).await;
	let all = "mail_webhook_sent_total 201\n";
	for _ in 0..3000 {
		if metrics.render().contains(all) {
			break;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	let rendered = metrics.render();
	assert!(rendered.contains(all), "{rendered}");
	assert!(
		rendered.contains("mail_webhook_failed_total 0\n"),
		"{rendered}"
	);
	assert_eq!(posts.load(Ordering::SeqCst), 201);
	let peak = peak.load(Ordering::SeqCst);
	assert!(peak <= 9, "{peak} requests were in flight at once");
}

#[tokio::test]
async fn a_removal_that_finds_no_place_in_time_counts_what_is_left() {
	let (url, seen) = webhook_receiver().await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Arc::new(
		Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_metrics(metrics.clone()),
	);
	let endpoint = webhook.default.clone().expect("endpoint");
	let _held: Vec<_> = (0..MAX_FIRST_ATTEMPTS_PER_ENDPOINT)
		.map(|_| endpoint.first.take().expect("place"))
		.collect();
	let postings = (0..3).map(|_| (None, event())).collect();
	let bounds = crate::queue::cancel::Bounds {
		in_flight: 8,
		deadline: Duration::from_millis(50),
	};

	crate::queue::cancel::post_in_turns(Arc::clone(&webhook), postings, bounds).await;

	assert!(seen.lock().expect("seen").is_empty());
	let rendered = metrics.render();
	assert!(
		rendered.contains("mail_webhook_failed_total 3\n"),
		"{rendered}"
	);
}

#[tokio::test]
async fn a_removal_waits_once_for_a_full_webhook_and_posts_every_event_to_the_other() {
	let (first_url, first) = signed_receiver().await;
	let (second_url, second) = signed_receiver().await;
	let config = alpha_twice(
		None,
		(&first_url, &fresh_secret()),
		(&second_url, &fresh_secret()),
	);
	let webhook = Arc::new(from_config(&config).expect("a poster"));
	let endpoint = webhook.tenants["a.example"][0].clone();
	let _held: Vec<_> = (0..MAX_FIRST_ATTEMPTS_PER_ENDPOINT / 2)
		.map(|_| endpoint.first.take().expect("place"))
		.collect();
	let postings = (0..3)
		.map(|_| (Some("a.example".to_string()), event()))
		.collect();
	let bounds = crate::queue::cancel::Bounds {
		in_flight: 8,
		deadline: Duration::from_secs(60),
	};

	// The clock is paused only over the wait for the full webhook: the posts
	// run on real sockets, in real time.
	tokio::time::pause();
	let started = tokio::time::Instant::now();
	let removal = tokio::spawn(crate::queue::cancel::post_in_turns(
		Arc::clone(&webhook),
		postings,
		bounds,
	));
	for _ in 0..16 {
		tokio::task::yield_now().await;
	}
	tokio::time::advance(crate::queue::cancel::FIRST_PLACE_WAIT).await;
	tokio::time::resume();
	removal.await.expect("removal");

	// One wait for the full webhook, not one for each event.
	let elapsed = started.elapsed();
	assert!(
		elapsed < 2 * crate::queue::cancel::FIRST_PLACE_WAIT,
		"{elapsed:?}"
	);
	settle(|| bodies(&second).len() == 3).await;
	assert_eq!(bodies(&second).len(), 3);
	assert!(bodies(&first).is_empty());
}

/// `alpha` with `count` webhooks at `url`, `beta` with one and the server-wide
/// one, all three of the latter at their own receivers.
fn alpha_with(count: usize, url: &str, beta: &str, server: &str) -> crate::config::Config {
	let secret = fresh_secret();
	let mut config = tenant_config(
		Some((server, &fresh_secret())),
		Some((url, &secret)),
		Some((beta, &fresh_secret())),
	);
	let hooks = &mut config.tenants[0].webhook.as_mut().expect("alpha").0;
	let hook = hooks[0].clone();
	hooks.resize(count, hook);
	config
}

#[tokio::test]
async fn a_tenant_with_silent_webhooks_leaves_places_for_the_other_events() {
	// Bound and never accepting: a request to it is never answered.
	let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
	let silent_url = format!("http://{}/hook", silent.local_addr().expect("address"));
	let (beta_url, beta) = webhook_receiver().await;
	let (server_url, server) = webhook_receiver().await;
	let config = alpha_with(4, &silent_url, &beta_url, &server_url);
	let mut webhook = from_config(&config).expect("a poster");
	// A bound of the size of the process's, not shared with other tests.
	let process = Arc::new(tokio::sync::Semaphore::new(MAX_FIRST_ATTEMPTS));
	let tenants = webhook.tenants.values_mut().flatten();
	for endpoint in tenants.chain(webhook.default.iter_mut()) {
		Arc::make_mut(endpoint).first.process = Arc::clone(&process);
	}

	for _ in 0..MAX_FIRST_ATTEMPTS_PER_ENDPOINT {
		let admitted = webhook.admit_as(Some("a.example"), Uuid::now_v7(), &event());
		tokio::spawn(admitted.send(false));
	}
	for endpoint in &webhook.tenants["a.example"] {
		assert_eq!(endpoint.first.endpoint.available_permits(), 0);
	}
	webhook.notify_for(Some("b.example"), &event()).await;
	webhook.notify_for(None, &event()).await;

	assert_eq!(beta.lock().expect("seen").len(), 1, "beta's event");
	assert_eq!(server.lock().expect("seen").len(), 1, "the server's event");
}

#[test]
fn five_webhooks_of_a_tenant_share_the_places_and_one_keeps_them_all() {
	let url = "http://127.0.0.1:9/hook";
	let webhook = from_config(&alpha_with(5, url, url, url)).expect("a poster");
	let places = |domain: Option<&str>| -> Vec<usize> {
		let endpoints = webhook.endpoints_for(domain);
		let free = endpoints
			.iter()
			.map(|e| e.first.endpoint.available_permits());
		free.collect()
	};
	assert_eq!(places(Some("a.example")), [25; 5]);
	assert_eq!(places(Some("b.example")), [128]);
	assert_eq!(places(None), [128]);
}

//! The one attempt of `notify_once_for`, the caller whose runtime ends when the
//! call returns: an event goes to the receiver of its domain only, and an
//! attempt that gets no answer is counted once and never retried.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::retry::{failed, scripted, sent};
use super::support::{bodies, quiet, signed_receiver, tenant_config};
use super::*;
use crate::test_support::fixtures::fresh_secret;

fn test_event() -> WebhookEvent {
	WebhookEvent::Test {
		message: TEST_MESSAGE.into(),
	}
}

#[tokio::test]
async fn a_503_is_one_failed_attempt_with_no_retry_and_the_permits_free() {
	// The script ends after the 503, so a retry would be answered 204 and
	// counted as sent: the sent counter staying at 0 is the proof of no retry.
	let (url, _state) = scripted(&[503]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays([Duration::from_millis(2); 3])
		.with_metrics(metrics.clone());
	webhook.notify_once_for(None, &test_event()).await;
	assert!(failed(&metrics, 1), "the 503 is counted once");
	assert!(sent(&metrics, 0));
	quiet().await;
	assert!(sent(&metrics, 0), "a retry was started");
	assert!(failed(&metrics, 1));
	assert_eq!(
		webhook
			.default
			.as_ref()
			.expect("endpoint")
			.permits
			.available_permits(),
		endpoint::MAX_PENDING_RETRIES,
		"all retry permits are free"
	);
}

#[tokio::test]
async fn a_204_is_one_sent_attempt_and_no_failure() {
	let (url, _state) = scripted(&[204]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_metrics(metrics.clone());
	webhook.notify_once_for(None, &test_event()).await;
	assert!(sent(&metrics, 1), "the 204 is counted as sent");
	assert!(failed(&metrics, 0));
}

#[tokio::test]
async fn a_tenant_domain_posts_once_to_its_own_receiver_signed_with_its_secret() {
	let (default_url, default) = signed_receiver().await;
	let (alpha_url, alpha) = signed_receiver().await;
	let (beta_url, beta) = signed_receiver().await;
	let secret = fresh_secret();
	let config = tenant_config(
		Some((&default_url, &fresh_secret())),
		Some((&alpha_url, &secret)),
		Some((&beta_url, &fresh_secret())),
	);
	let webhook = from_config(&config).expect("a poster");
	let event = WebhookEvent::MessageReceived {
		account: "alice@a.example".into(),
		from: "origin@elsewhere.example".into(),
		subject: None,
		message_id: None,
	};
	webhook
		.admit_as(Some("a.example"), Uuid::from_u128(1), &event)
		.send(false)
		.await;
	let received = alpha.lock().expect("lock").clone();
	assert_eq!(received.len(), 1, "alpha got one POST");
	let (body, signature) = &received[0];
	assert_eq!(
		signature.as_deref(),
		Some(sign(&secret, body.as_bytes()).as_str()),
		"signed with the tenant's secret"
	);
	assert!(bodies(&beta).is_empty(), "beta saw alpha's event");
	assert!(
		bodies(&default).is_empty(),
		"the server-wide receiver saw it"
	);
}

#[tokio::test(start_paused = true)]
async fn a_receiver_that_never_answers_gets_one_post_and_no_retry() {
	let posts = Arc::new(AtomicUsize::new(0));
	let counter = Arc::clone(&posts);
	let app = axum::Router::new().route(
		"/hook",
		axum::routing::post(move || {
			let counter = Arc::clone(&counter);
			async move {
				counter.fetch_add(1, Ordering::SeqCst);
				std::future::pending::<&'static str>().await
			}
		}),
	);
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
	tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_metrics(metrics.clone());
	let event = WebhookEvent::Test {
		message: TEST_MESSAGE.into(),
	};
	// The client's timeout is 15 seconds and is fixed in the client. The clock
	// is paused, so the wait costs no real time.
	webhook.notify_once_for(None, &event).await;
	assert_eq!(posts.load(Ordering::SeqCst), 1, "one POST");
	assert!(
		metrics.render().contains("mail_webhook_failed_total 1\n"),
		"{}",
		metrics.render()
	);
	assert!(
		metrics.render().contains("mail_webhook_sent_total 0\n"),
		"{}",
		metrics.render()
	);
	// A retry, had one been started, would have come within the production
	// waits of 5 seconds and up.
	tokio::time::sleep(Duration::from_secs(300)).await;
	assert_eq!(posts.load(Ordering::SeqCst), 1, "no retry started");
}

#[tokio::test]
async fn a_404_is_one_failed_attempt_and_no_second_post_follows() {
	// The script ends after the 404, so a second post would be answered 204
	// and counted as sent: the sent counter staying at 0 is the proof.
	let (url, _state) = scripted(&[404]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays([Duration::from_millis(2); 3])
		.with_metrics(metrics.clone());
	webhook.notify_once_for(None, &test_event()).await;
	assert!(failed(&metrics, 1), "the 404 is counted once");
	quiet().await;
	assert!(sent(&metrics, 0), "a second post was made");
	assert!(failed(&metrics, 1));
}

#[tokio::test]
async fn a_refused_connection_is_one_failed_attempt_and_no_retry_follows() {
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private("http://127.0.0.1:1/hook", None)
		.expect("webhook")
		.with_retry_delays([Duration::from_millis(2); 3])
		.with_metrics(metrics.clone());
	webhook.notify_once_for(None, &test_event()).await;
	assert!(
		failed(&metrics, 1),
		"the refused connection is counted once"
	);
	quiet().await;
	// A retry would fail the same way and be counted a second time.
	assert!(failed(&metrics, 1), "a retry was started");
	assert!(sent(&metrics, 0));
}

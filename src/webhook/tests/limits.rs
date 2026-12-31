//! The bounds of the retries: the waits of an endpoint are capped at 64 at a
//! time, and an event that finds no free slot is dropped and counted, while
//! the other endpoints keep their own slots.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::support::{settle, tenant_config};
use super::*;

/// What the handler of [`receiver`] shares: the bodies it got and the
/// statuses still to answer.
type Shared = (Arc<Mutex<Vec<String>>>, Arc<Mutex<Vec<u16>>>);

/// A receiver that answers the given statuses in order, 204 once they run
/// out, and keeps what it was sent.
async fn receiver(statuses: Vec<u16>) -> (String, Arc<Mutex<Vec<String>>>) {
	let seen = Arc::new(Mutex::new(Vec::new()));
	let remaining = Arc::new(Mutex::new(statuses));
	async fn handler(
		axum::extract::State((seen, remaining)): axum::extract::State<Shared>,
		body: String,
	) -> axum::http::StatusCode {
		seen.lock().expect("seen lock").push(body);
		let mut remaining = remaining.lock().expect("status lock");
		let status = if remaining.is_empty() {
			204
		} else {
			remaining.remove(0)
		};
		axum::http::StatusCode::from_u16(status).expect("status")
	}
	let app = axum::Router::new()
		.route("/hook", axum::routing::post(handler))
		.with_state((seen.clone(), remaining));
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let address = listener.local_addr().expect("address");
	tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
	(format!("http://{address}/hook"), seen)
}

#[tokio::test]
async fn retry_exhaustion_returns_permits_and_counts_one_failure() {
	let (url, _) = receiver(vec![503; 4]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays([Duration::from_millis(1); 3])
		.with_metrics(metrics.clone());
	webhook
		.notify(&WebhookEvent::Test {
			message: TEST_MESSAGE.into(),
		})
		.await;
	settle(|| metrics.render().contains("mail_webhook_failed_total 1\n")).await;
	assert_eq!(
		webhook
			.default
			.as_ref()
			.expect("endpoint")
			.permits
			.available_permits(),
		endpoint::MAX_PENDING_RETRIES
	);
}

#[tokio::test]
async fn tenant_alias_drops_when_domain_endpoint_has_no_retry_permits() {
	let (url, seen) = receiver(vec![503]).await;
	let config = tenant_config(None, Some((&url, "tenant-secret")), None);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = crate::webhook::from_config(&config)
		.expect("poster")
		.with_metrics(metrics.clone());
	let endpoint = webhook
		.tenants
		.get("a.example")
		.and_then(Option::as_ref)
		.expect("tenant endpoint");
	let _held: Vec<_> = (0..endpoint::MAX_PENDING_RETRIES)
		.map(|_| {
			endpoint
				.permits
				.clone()
				.try_acquire_owned()
				.expect("permit")
		})
		.collect();
	webhook
		.notify_received(
			&WebhookEvent::MessageReceived {
				account: "x@alias-a.example".into(),
				from: String::new(),
				subject: None,
				message_id: None,
			},
			[0; 32],
		)
		.await;
	settle(|| metrics.render().contains("mail_webhook_failed_total 1\n")).await;
	assert_eq!(seen.lock().expect("seen lock").len(), 1, "one attempt only");
	assert_eq!(endpoint.permits.available_permits(), 0);
}

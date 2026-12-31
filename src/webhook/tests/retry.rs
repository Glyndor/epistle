//! Retries of a failed webhook post: which failures are tried again, how many
//! times, that the retries carry the same body and signature, that a
//! refused destination is not retried, and that one dead endpoint cannot use
//! up the retries of another.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};

use super::support::{settle, tenant_config};
use super::*;
use crate::webhook::endpoint::Attempt;

/// What a scripted receiver got: body and signature of each request.
#[derive(Default)]
pub(super) struct Scripted {
	/// The status answered to each request in turn; 204 once the script ends.
	statuses: Mutex<VecDeque<u16>>,
	seen: Mutex<Vec<(String, Option<String>)>>,
}

impl Scripted {
	/// The body of each request, in order.
	pub(super) fn bodies(&self) -> Vec<String> {
		posts(self).into_iter().map(|(body, _)| body).collect()
	}
}

/// A receiver that answers the given statuses in order.
pub(super) async fn scripted(statuses: &[u16]) -> (String, Arc<Scripted>) {
	let state = Arc::new(Scripted {
		statuses: Mutex::new(statuses.iter().copied().collect()),
		seen: Mutex::new(Vec::new()),
	});
	async fn handler(
		State(state): State<Arc<Scripted>>,
		headers: HeaderMap,
		body: String,
	) -> StatusCode {
		let signature = headers
			.get("x-webhook-signature")
			.and_then(|value| value.to_str().ok())
			.map(str::to_string);
		state.seen.lock().expect("lock").push((body, signature));
		let next = state
			.statuses
			.lock()
			.expect("lock")
			.pop_front()
			.unwrap_or(204);
		StatusCode::from_u16(next).expect("a status")
	}
	let app = axum::Router::new()
		.route("/hook", axum::routing::post(handler))
		.with_state(state.clone());
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let addr = listener.local_addr().expect("addr");
	tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
	(format!("http://{addr}/hook"), state)
}

fn event() -> WebhookEvent {
	WebhookEvent::Test {
		message: TEST_MESSAGE.into(),
	}
}

/// Retry waits short enough for a test.
const FAST: [Duration; 3] = [Duration::from_millis(2); 3];

/// Shorten the retry waits of every endpoint of `webhook`. For tests that
/// wait for a failure the production waits (5 s and up) would be too long.
pub(super) fn fast_retries(mut webhook: Webhook) -> Webhook {
	let tenants = webhook
		.tenants
		.values_mut()
		.filter_map(|tenant| tenant.as_mut());
	// A tenant's endpoint is shared by its domains and aliases, so each slot
	// gets a copy; the copies share the permits, so the bound is the same.
	for endpoint in webhook.default.iter_mut().chain(tenants) {
		*endpoint = Arc::new((**endpoint).clone().with_delays(FAST));
	}
	webhook
}

fn posts(state: &Scripted) -> Vec<(String, Option<String>)> {
	state.seen.lock().expect("lock").clone()
}

pub(super) fn failed(metrics: &crate::metrics::Metrics, count: u32) -> bool {
	metrics
		.render()
		.contains(&format!("mail_webhook_failed_total {count}\n"))
}

pub(super) fn sent(metrics: &crate::metrics::Metrics, count: u32) -> bool {
	metrics
		.render()
		.contains(&format!("mail_webhook_sent_total {count}\n"))
}

async fn wait_for(predicate: impl Fn() -> bool) {
	let reached = tokio::time::timeout(Duration::from_secs(2), async {
		while !predicate() {
			tokio::task::yield_now().await;
		}
	})
	.await;
	assert!(
		reached.is_ok(),
		"condition did not become true before timeout"
	);
}

async fn retry_case(statuses: &[u16], expected_posts: usize, sent_count: u32, failed_count: u32) {
	let (url, state) = scripted(statuses).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays(FAST)
		.with_metrics(metrics.clone());
	webhook.notify(&event()).await;
	wait_for(|| {
		sent(&metrics, sent_count)
			&& failed(&metrics, failed_count)
			&& webhook
				.default
				.as_ref()
				.expect("endpoint")
				.permits
				.available_permits()
				== endpoint::MAX_PENDING_RETRIES
	})
	.await;
	assert_eq!(posts(&state).len(), expected_posts);
	assert_eq!(
		webhook
			.default
			.as_ref()
			.expect("endpoint")
			.permits
			.available_permits(),
		endpoint::MAX_PENDING_RETRIES,
		"all retry permits are returned at the end"
	);
}

#[tokio::test]
async fn retry_ends_pin_posts_metrics_and_permit_release() {
	retry_case(&[503, 404], 2, 0, 1).await;
	retry_case(&[500, 204], 2, 1, 0).await;
	retry_case(&[503, 503, 204], 3, 1, 0).await;
}

#[tokio::test]
async fn the_sixty_fifth_retrying_event_is_dropped_when_no_permit_is_left() {
	let (url, state) = scripted(&[503; 65]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays([Duration::from_secs(3600); 3])
		.with_metrics(metrics.clone());
	for _ in 0..65 {
		webhook.notify(&event()).await;
	}
	wait_for(|| failed(&metrics, 1)).await;
	assert_eq!(posts(&state).len(), 65);
	assert!(sent(&metrics, 0));
	assert_eq!(
		webhook
			.default
			.as_ref()
			.expect("endpoint")
			.permits
			.available_permits(),
		0
	);
}

#[tokio::test]
async fn a_refused_connection_is_transient_without_address_disclosure() {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let address = listener.local_addr().expect("address").to_string();
	drop(listener);
	let url = format!("http://{address}/hook");
	let endpoint = Endpoint::build(&url, None, true).expect("endpoint");
	match endpoint.post_once(b"{}".to_vec()).await {
		Attempt::Transient(reason) => {
			assert!(!reason.contains(&address));
			assert!(!reason.contains(&url));
		}
		_ => panic!("expected transient connection failure"),
	}
}

#[tokio::test]
async fn a_503_then_a_204_is_two_posts_with_the_same_body_and_signature() {
	let (url, state) = scripted(&[503, 204]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, Some("topsecret".into()))
		.expect("webhook")
		.with_retry_delays(FAST)
		.with_metrics(metrics.clone());
	webhook.notify(&event()).await;
	settle(|| sent(&metrics, 1)).await;
	let posts = posts(&state);
	assert_eq!(posts.len(), 2);
	assert_eq!(posts[0].0, posts[1].0, "the retry resends the same body");
	assert!(posts[0].1.is_some(), "the post is signed");
	assert_eq!(posts[0].1, posts[1].1, "and carries the same signature");
	let signature = posts[0].1.as_deref().expect("signature");
	let hex = signature.strip_prefix("sha256=").expect("signature prefix");
	let bytes = hex
		.as_bytes()
		.as_chunks::<2>()
		.0
		.iter()
		.map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("byte"))
		.collect::<Vec<_>>();
	let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"topsecret");
	ring::hmac::verify(&key, posts[0].0.as_bytes(), &bytes).expect("signature verifies over body");
	assert!(failed(&metrics, 0));
}

#[test]
fn runtime_shutdown_cancels_pending_retries_and_returns_permits() {
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	let endpoint = runtime.block_on(async {
		let (url, _) = scripted(&[503]).await;
		let webhook = Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_retry_delays([Duration::from_secs(3600); 3]);
		webhook.notify(&event()).await;
		webhook.default.as_ref().expect("endpoint").clone()
	});
	assert_eq!(
		endpoint.permits.available_permits(),
		endpoint::MAX_PENDING_RETRIES - 1
	);
	drop(runtime);
	assert_eq!(
		endpoint.permits.available_permits(),
		endpoint::MAX_PENDING_RETRIES
	);
}

#[tokio::test]
async fn four_503s_are_four_posts_and_one_failure() {
	let (url, state) = scripted(&[503, 503, 503, 503]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays(FAST)
		.with_metrics(metrics.clone());
	webhook.notify(&event()).await;
	settle(|| failed(&metrics, 1)).await;
	assert_eq!(posts(&state).len(), 4, "one attempt and three retries");
	assert!(sent(&metrics, 0));
}

#[tokio::test]
async fn the_event_id_is_the_first_field_and_the_same_on_every_attempt_of_one_event() {
	let (url, state) = scripted(&[503, 503, 503, 503]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays(FAST)
		.with_metrics(metrics.clone());
	webhook.notify(&event()).await;
	settle(|| failed(&metrics, 1)).await;
	webhook.notify(&event()).await;
	settle(|| sent(&metrics, 1)).await;
	let posts = posts(&state);
	assert_eq!(
		posts.len(),
		5,
		"four attempts of the first event, one of the second"
	);
	let event_id = |body: &str| -> String {
		assert!(
			body.starts_with("{\"event_id\":"),
			"event_id is not the first field: {body}"
		);
		let value: serde_json::Value = serde_json::from_str(body).expect("json");
		let id = value["event_id"].as_str().expect("event_id is a string");
		uuid::Uuid::parse_str(id).expect("event_id is a UUID");
		id.to_string()
	};
	let first = event_id(&posts[0].0);
	for (body, _) in &posts[1..4] {
		assert_eq!(body, &posts[0].0, "a retry posts other bytes");
		assert_eq!(event_id(body), first);
	}
	let second = event_id(&posts[4].0);
	assert_ne!(first, second, "two events share an event_id");
}

#[tokio::test]
async fn a_404_a_401_and_a_302_are_one_post_and_one_failure() {
	for status in [404, 401, 302] {
		let (url, state) = scripted(&[status]).await;
		let metrics = Arc::new(crate::metrics::Metrics::new());
		let webhook = Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_retry_delays(FAST)
			.with_metrics(metrics.clone());
		webhook.notify(&event()).await;
		settle(|| failed(&metrics, 1)).await;
		assert_eq!(posts(&state).len(), 1, "status {status} is not retried");
		assert!(sent(&metrics, 0), "status {status} is not a success");
	}
}

#[tokio::test]
async fn a_429_and_a_408_are_retried() {
	for status in [429, 408] {
		let (url, state) = scripted(&[status, 204]).await;
		let metrics = Arc::new(crate::metrics::Metrics::new());
		let webhook = Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_retry_delays(FAST)
			.with_metrics(metrics.clone());
		webhook.notify(&event()).await;
		settle(|| sent(&metrics, 1)).await;
		assert_eq!(posts(&state).len(), 2, "status {status} is retried");
	}
}

#[tokio::test]
async fn a_refused_port_is_retried_and_then_counted_once() {
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private("http://127.0.0.1:1/hook", None)
		.expect("webhook")
		.with_retry_delays(FAST)
		.with_metrics(metrics.clone());
	webhook.notify(&event()).await;
	settle(|| failed(&metrics, 1)).await;
	assert!(sent(&metrics, 0));
}

#[tokio::test]
async fn a_destination_refused_by_policy_is_final_and_never_receives_a_request() {
	// The receiver listens on loopback; the name `localhost` resolves to it,
	// and the policy resolver refuses every address the name gives. The
	// refusal is a connect failure, and it is not retried.
	let (url, state) = scripted(&[]).await;
	let port = reqwest::Url::parse(&url)
		.expect("url")
		.port()
		.expect("port");
	let localhost = format!("http://localhost:{port}/hook");
	let metrics = Arc::new(crate::metrics::Metrics::new());
	// The waits are an hour long: if the refusal were retried, no failure
	// would be counted here and a retry task would hold a permit.
	let webhook = Webhook::new(&localhost, None)
		.expect("webhook")
		.with_retry_delays([Duration::from_secs(3600); 3])
		.with_metrics(metrics.clone());
	webhook.notify(&event()).await;
	assert!(failed(&metrics, 1), "counted once, at once");
	assert_eq!(
		webhook
			.default
			.as_ref()
			.expect("endpoint")
			.permits
			.available_permits(),
		endpoint::MAX_PENDING_RETRIES,
		"no retry task was started"
	);
	assert!(posts(&state).is_empty(), "nothing reached the receiver");
	let endpoint = Endpoint::build(&localhost, None, false).expect("endpoint");
	assert!(matches!(
		endpoint.post_once(b"{}".to_vec()).await,
		Attempt::Final(_)
	));
	assert!(posts(&state).is_empty(), "nothing reached the receiver");
}

#[tokio::test]
async fn notify_returns_before_the_first_retry_is_made() {
	let (url, state) = scripted(&[503, 204]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays([Duration::from_secs(5); 3])
		.with_metrics(metrics.clone());
	let started = Instant::now();
	webhook.notify(&event()).await;
	assert!(
		started.elapsed() < Duration::from_secs(1),
		"the caller waited"
	);
	assert_eq!(posts(&state).len(), 1, "only the first attempt so far");
	assert!(sent(&metrics, 0) && failed(&metrics, 0), "no outcome yet");
}

#[tokio::test]
async fn a_full_bound_drops_one_tenants_event_and_leaves_another_retrying() {
	let (default_url, _) = scripted(&[]).await;
	let (alpha_url, alpha) = scripted(&[503, 503, 503, 503]).await;
	let (beta_url, beta) = scripted(&[503, 204]).await;
	let config = tenant_config(
		Some((&default_url, "default-secret")),
		Some((&alpha_url, "alpha-secret")),
		Some((&beta_url, "beta-secret")),
	);
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let mut webhook = crate::webhook::from_config(&config)
		.expect("a poster")
		.with_metrics(metrics.clone());
	// Alpha's endpoint has no free slot left.
	let alpha_endpoint = webhook
		.tenants
		.get("a.example")
		.and_then(|tenant| tenant.as_ref())
		.expect("alpha's endpoint");
	let _held: Vec<_> = (0..endpoint::MAX_PENDING_RETRIES)
		.map(|_| {
			alpha_endpoint
				.permits
				.clone()
				.try_acquire_owned()
				.expect("a slot")
		})
		.collect();
	// Beta's retry waits are shortened; the production ones are 5 s and up.
	let beta_endpoint = webhook
		.tenants
		.get_mut("b.example")
		.and_then(|tenant| tenant.as_mut())
		.and_then(Arc::get_mut)
		.expect("beta's endpoint");
	beta_endpoint.delays = FAST;

	webhook.notify_for(Some("a.example"), &event()).await;
	assert_eq!(posts(&alpha).len(), 1, "alpha made one attempt and dropped");
	assert!(failed(&metrics, 1));

	webhook.notify_for(Some("b.example"), &event()).await;
	settle(|| sent(&metrics, 1)).await;
	assert_eq!(posts(&beta).len(), 2, "beta still retried");
	assert!(failed(&metrics, 1), "beta's event was not given up");
}

#[tokio::test]
async fn send_test_against_a_503_makes_one_post() {
	let (url, state) = scripted(&[503]).await;
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_retry_delays(FAST);
	let status = webhook.send_test().await.expect("an answer");
	assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
	tokio::time::sleep(Duration::from_millis(50)).await;
	assert_eq!(posts(&state).len(), 1, "the test event is never retried");
}

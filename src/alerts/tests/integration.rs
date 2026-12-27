//! End-to-end test for the alert engine runner: drives a real rule against a
//! real `Metrics` counter, captures the webhook delivery, and asserts that the
//! cooldown gate blocks re-fires.

use std::sync::{Arc, Mutex};

use crate::alerts::{DispatchContext, EngineHandle, Verdict, context, evaluate, run};
use crate::config::{Alert, AlertOp};
use crate::metrics::Metrics;
use crate::smtp::session::AcceptedMessage;
use crate::storage::FsSpool;
use crate::webhook::{Webhook, WebhookEvent};

pub(super) async fn capture_server(captured: Arc<Mutex<Vec<WebhookEvent>>>) -> String {
	use axum::extract::State;
	use axum::http::HeaderMap;
	async fn handler(
		State(captured): State<Arc<Mutex<Vec<WebhookEvent>>>>,
		headers: HeaderMap,
		body: String,
	) -> &'static str {
		let _ = headers;
		let event: WebhookEvent = serde_json::from_str(&body).expect("valid webhook payload");
		captured.lock().expect("lock").push(event);
		"ok"
	}
	let app = axum::Router::new()
		.route("/hook", axum::routing::post(handler))
		.with_state(captured);
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let addr = listener.local_addr().expect("addr");
	tokio::spawn(async move {
		axum::serve(listener, app).await.expect("serve");
	});
	format!("http://{addr}/hook")
}

fn alert_rule_bounced_ge_50(window_secs: u64, cooldown_secs: u64) -> Alert {
	Alert {
		name: "bounce-storm".into(),
		metric: "bounced".into(),
		op: AlertOp::Ge,
		threshold: 50,
		window_secs,
		cooldown_secs,
		enabled: true,
		webhook: true,
		email: Vec::new(),
	}
}

/// Drive a real `run()` with a 1-second window: spawn the engine, hit the
/// counter enough times to cross the threshold, wait for the second tick to
/// evaluate the resulting delta, then check the captured webhook payload.
#[tokio::test(start_paused = false)]
async fn runner_fires_webhook_when_counter_crosses_threshold() {
	let captured: Arc<Mutex<Vec<WebhookEvent>>> = Arc::new(Mutex::new(Vec::new()));
	let url = capture_server(captured.clone()).await;
	let webhook = Arc::new(Webhook::new_allowing_private(&url, None).expect("webhook"));
	let metrics = Arc::new(Metrics::new());
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let ctx: DispatchContext = context(Some(webhook), spool, "mail.example.org".into(), true, true);

	let rules = vec![alert_rule_bounced_ge_50(1, 1)];
	let handle: EngineHandle = run(rules, Arc::clone(&metrics), ctx).expect("engine started");

	// First tick: warmup — record the baseline (0), no fire. Wait long enough
	// for the warmup to land.
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	// Counter goes from 0 to 60 between the warmup sample and the next tick.
	for _ in 0..60 {
		metrics.bounced();
	}
	// Second tick: delta = 60, fires.
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

	handle.stop();

	let events = captured.lock().expect("lock").clone();
	assert_eq!(events.len(), 1, "exactly one fire");
	let event = &events[0];
	match event {
		WebhookEvent::MetricAlert {
			name,
			metric,
			value,
			threshold,
			window_secs,
		} => {
			assert_eq!(name, "bounce-storm");
			assert_eq!(metric, "bounced");
			assert_eq!(*value, 60);
			assert_eq!(*threshold, 50);
			assert_eq!(*window_secs, 1);
		}
		other => panic!("expected metric_alert, got {other:?}"),
	}
}

/// Two consecutive fires with no break in the condition: only the first one
/// reaches the webhook — the cooldown plus the hysteresis latch keep the
/// second quiet, no matter how many ticks pass.
#[tokio::test(start_paused = false)]
async fn runner_respects_cooldown_and_hysteresis() {
	let captured: Arc<Mutex<Vec<WebhookEvent>>> = Arc::new(Mutex::new(Vec::new()));
	let url = capture_server(captured.clone()).await;
	let webhook = Arc::new(Webhook::new_allowing_private(&url, None).expect("webhook"));
	let metrics = Arc::new(Metrics::new());
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let ctx = context(Some(webhook), spool, "mail.example.org".into(), true, true);

	let rules = vec![alert_rule_bounced_ge_50(1, 60)];
	let handle = run(rules, Arc::clone(&metrics), ctx).expect("engine started");

	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	for _ in 0..60 {
		metrics.bounced();
	}
	// Three ticks after the first fire. Each tick sees a delta ≥ 50; the
	// cooldown (60s) gates the second, and once the cooldown elapses the
	// hysteresis latch keeps it quiet because the condition never went false.
	for _ in 0..3 {
		for _ in 0..60 {
			metrics.bounced();
		}
		tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	}

	handle.stop();

	let events = captured.lock().expect("lock").clone();
	assert_eq!(events.len(), 1, "exactly one fire");
}

/// An alert that requests email ends up on the spool, with the configured
/// `name` in the subject and the rule's inputs in the body.
#[tokio::test]
async fn runner_queues_alert_email_to_spool() {
	let metrics = Arc::new(Metrics::new());
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let captured_spool = Arc::clone(&spool);
	let ctx = context(
		None,
		Arc::clone(&spool),
		"mail.example.org".into(),
		true,
		true,
	);

	let rules = vec![Alert {
		name: "bounce-storm".into(),
		metric: "bounced".into(),
		op: AlertOp::Ge,
		threshold: 50,
		window_secs: 1,
		cooldown_secs: 1,
		enabled: true,
		webhook: false,
		email: vec!["ops@example.org".into()],
	}];
	let handle = run(rules, Arc::clone(&metrics), ctx).expect("engine started");

	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	for _ in 0..60 {
		metrics.bounced();
	}
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

	handle.stop();

	let ids = captured_spool.list().expect("spool list");
	assert_eq!(ids.len(), 1, "one alert email spooled");
	let entry = captured_spool.load(ids[0]).expect("spool load");
	let message: AcceptedMessage = AcceptedMessage {
		reverse_path: "epistle-alerts@mail.example.org".into(),
		recipients: vec!["ops@example.org".into()],
		data: entry.data.clone(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	};
	let _ = message;
	let rendered = String::from_utf8(entry.data.clone()).expect("utf-8 body");
	assert!(
		rendered.contains("Subject: [epistle] alert: bounce-storm"),
		"{rendered}"
	);
	assert!(rendered.contains("Rule:      bounce-storm"), "{rendered}");
	assert!(rendered.contains("Metric:    bounced"), "{rendered}");
	assert!(rendered.contains("Delta:     60"), "{rendered}");
	assert!(rendered.contains("Condition: >= 50"), "{rendered}");
	assert!(
		rendered.contains("To: ops@example.org"),
		"single-recipient To: line: {rendered}"
	);
}

/// Empty config -> no task spawned. `run()` returns `None` and the caller
/// never observes a handle to leak.
#[tokio::test]
async fn empty_rules_returns_none() {
	let metrics = Arc::new(Metrics::new());
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let ctx = context(None, spool, "mail.example.org".into(), true, true);
	assert!(run(Vec::new(), metrics, ctx).is_none());
}

/// A rule whose metric does not exist is dropped at compile time: `run()`
/// returns `None`, no task is spawned, no panic.
#[tokio::test]
async fn unknown_metric_at_compile_is_dropped() {
	let metrics = Arc::new(Metrics::new());
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let ctx = context(None, spool, "mail.example.org".into(), true, true);
	let rules = vec![Alert {
		name: "broken".into(),
		metric: "not_a_counter".into(),
		op: AlertOp::Ge,
		threshold: 1,
		window_secs: 1,
		cooldown_secs: 1,
		enabled: true,
		webhook: true,
		email: Vec::new(),
	}];
	assert!(run(rules, metrics, ctx).is_none());
}

/// Sanity: the pure evaluator's verdict survives a round-trip through a
/// non-default rule. Catches any accidental move or copy regressions on
/// `CompiledRule`.
#[test]
fn evaluate_returns_fire_then_holds_in_cooldown() {
	let rule = crate::alerts::CompiledRule::for_test("bounced", AlertOp::Ge, 50, 60, 60);
	let mut state = crate::alerts::State::new();
	assert_eq!(evaluate(&rule, &mut state, 60, 1_000), Verdict::Fire);
	assert_eq!(evaluate(&rule, &mut state, 70, 1_010), Verdict::Hold);
}

/// A rule switched off with `enabled = false` starts no task, so it never
/// samples a counter or fires; its enabled neighbour still runs.
#[tokio::test]
async fn a_disabled_rule_is_not_started() {
	let metrics = Arc::new(Metrics::new());
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let ctx = context(None, spool, "mail.example.org".into(), true, true);
	let mut off = alert_rule_bounced_ge_50(1, 1);
	off.enabled = false;
	assert!(
		run(vec![off.clone()], Arc::clone(&metrics), ctx.clone()).is_none(),
		"a lone disabled rule must not start the engine"
	);
	let mut on = alert_rule_bounced_ge_50(1, 1);
	on.name = "other".into();
	let handle = run(vec![off, on], metrics, ctx).expect("the enabled rule starts");
	handle.stop();
}

/// A rule that emails on any sample above zero, with a one-second window.
fn startup_rule(metric: &str) -> Alert {
	Alert {
		name: format!("startup-{metric}"),
		metric: metric.into(),
		op: AlertOp::Ge,
		threshold: 1,
		window_secs: 1,
		cooldown_secs: 60,
		enabled: true,
		webhook: false,
		email: vec!["ops@example.org".into()],
	}
}

/// Start an engine with one email rule on `metric` and return how many alert
/// emails are spooled shortly after. The first tick runs at once, so this does
/// not wait for a window to pass.
async fn spooled_alerts(metrics: Arc<Metrics>, metric: &str) -> usize {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = Arc::new(FsSpool::open(dir.path()).expect("spool"));
	let ctx = context(
		None,
		Arc::clone(&spool),
		"mail.example.org".into(),
		true,
		true,
	);
	let handle = run(vec![startup_rule(metric)], metrics, ctx).expect("engine");
	tokio::time::sleep(std::time::Duration::from_millis(300)).await;
	handle.stop();
	spool.list().expect("list").len()
}

/// `database_unavailable` and `clock_drift_exceeded` are counted by `serve`
/// before the engine starts. Their rules fire on the first tick instead of
/// taking the event into the warm-up baseline.
#[tokio::test]
async fn a_startup_counter_fires_its_rule_on_the_first_tick() {
	let metrics = Arc::new(Metrics::new());
	metrics.database_unavailable();
	metrics.clock_drift_exceeded();
	assert_eq!(
		spooled_alerts(Arc::clone(&metrics), "database_unavailable").await,
		1
	);
	assert_eq!(spooled_alerts(metrics, "clock_drift_exceeded").await, 1);
}

/// An ordinary counter that is above the threshold at start is still
/// baselined on the first tick, so only growth after that fires it.
#[tokio::test]
async fn an_ordinary_counter_is_baselined_on_the_first_tick() {
	let metrics = Arc::new(Metrics::new());
	metrics.bounced();
	assert_eq!(spooled_alerts(metrics, "bounced").await, 0);
}

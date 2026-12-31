//! The `event_id` of an event about something stored, and what becomes of an
//! event still waiting when the runtime stops.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use super::retry::{failed, scripted, sent};
use super::*;

fn delivered(spool_id: Uuid, recipient: &str) -> WebhookEvent {
	WebhookEvent::Delivered {
		spool_id,
		recipient: recipient.into(),
		message_id: None,
		remote: None,
		extra: Default::default(),
	}
}

#[test]
fn an_event_about_a_queue_entry_has_the_id_of_the_entry_and_the_recipient() {
	let entry = Uuid::from_u128(1);
	let first = id::of(&delivered(entry, "a@example.net"));
	assert_eq!(first, id::of(&delivered(entry, "a@example.net")));
	assert_ne!(first, id::of(&delivered(entry, "b@example.net")));
	assert_ne!(
		first,
		id::of(&delivered(Uuid::from_u128(2), "a@example.net"))
	);
	let suppressed = WebhookEvent::Suppressed {
		spool_id: entry,
		recipient: "a@example.net".into(),
		extra: Default::default(),
	};
	assert_ne!(first, id::of(&suppressed), "another event of the recipient");
	assert_eq!(first.get_version_num(), 8);
}

#[test]
fn a_received_message_has_the_id_of_its_bytes_and_recipient() {
	let digest = crate::evidence::record::sha256(b"one message");
	let first = id::received("a@example.org", "s@example.net", &digest);
	assert_eq!(
		first,
		id::received("a@example.org", "s@example.net", &digest)
	);
	assert_ne!(
		first,
		id::received("b@example.org", "s@example.net", &digest)
	);
	let other = crate::evidence::record::sha256(b"another message");
	assert_ne!(
		first,
		id::received("a@example.org", "s@example.net", &other)
	);
}

#[tokio::test]
async fn the_same_stored_event_posted_twice_is_the_same_bytes() {
	let (url, state) = scripted(&[]).await;
	let webhook = Webhook::new_allowing_private(&url, None).expect("webhook");
	let event = delivered(Uuid::from_u128(1), "a@example.net");
	webhook.notify(&event).await;
	webhook.notify(&event).await;
	let posts = state.bodies();
	assert_eq!(posts.len(), 2);
	assert_eq!(posts[0], posts[1]);
}

#[test]
fn an_event_waiting_when_the_runtime_stops_is_counted_as_failed() {
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	let metrics = Arc::new(crate::metrics::Metrics::new());
	runtime.block_on(async {
		let (url, _) = scripted(&[503]).await;
		let webhook = Webhook::new_allowing_private(&url, None)
			.expect("webhook")
			.with_retry_delays([Duration::from_secs(3600); 3])
			.with_metrics(metrics.clone());
		webhook
			.notify(&delivered(Uuid::from_u128(1), "a@example.net"))
			.await;
	});
	assert!(failed(&metrics, 0), "still waiting");
	drop(runtime);
	assert!(failed(&metrics, 1));
	assert!(sent(&metrics, 0));
}

#[tokio::test]
async fn an_answered_post_that_is_never_collected_counts_as_sent() {
	let (url, _) = scripted(&[]).await;
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let webhook = Webhook::new_allowing_private(&url, None)
		.expect("webhook")
		.with_metrics(metrics.clone());
	let event = delivered(Uuid::from_u128(1), "a@example.net");
	let mut posting = Box::pin(webhook.notify(&event));
	// One poll starts the post, and nothing polls for its result again.
	std::future::poll_fn(|context| {
		let _ = posting.as_mut().poll(context);
		std::task::Poll::Ready(())
	})
	.await;
	for _ in 0..400 {
		if sent(&metrics, 1) {
			break;
		}
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	drop(posting);
	assert!(sent(&metrics, 1));
	assert!(failed(&metrics, 0));
}

#[tokio::test]
async fn a_received_message_is_posted_under_the_id_of_its_bytes() {
	let (url, state) = scripted(&[]).await;
	let webhook = Webhook::new_allowing_private(&url, None).expect("webhook");
	let event = WebhookEvent::MessageReceived {
		account: "a@example.org".into(),
		from: "s@example.net".into(),
		subject: None,
		message_id: None,
	};
	let one = crate::evidence::record::sha256(b"one message");
	let other = crate::evidence::record::sha256(b"another message");
	for digest in [one, one, other] {
		webhook.notify_received(&event, digest).await;
	}
	let ids: Vec<serde_json::Value> = state
		.bodies()
		.iter()
		.map(|body| serde_json::from_str::<serde_json::Value>(body).expect("json"))
		.map(|body| body["event_id"].clone())
		.collect();
	assert_eq!(ids.len(), 3);
	assert_eq!(ids[0], ids[1], "the same bytes");
	assert_ne!(ids[0], ids[2], "other bytes");
}

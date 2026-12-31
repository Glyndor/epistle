//! The `event_id` of an event. An event about something the server keeps (a
//! queue entry, a message, a warm-up day) takes its id from that thing, so
//! that the same event, found again after a restart, is posted under the id it
//! had. An event with nothing stored behind it takes a random one.
//!
//! A derived id is the first 16 bytes of the SHA-256 of [`NAMESPACE`] followed
//! by each part, preceded by its length as 8 big-endian bytes, marked as a
//! version 8 UUID (RFC 9562).

use uuid::Uuid;

use super::WebhookEvent;

/// The namespace of the derived ids. It never changes: another one would give
/// every stored thing a new id.
const NAMESPACE: Uuid = Uuid::from_u128(0x6f1c_2b9a_4d3e_4a57_9c1e_8b2f_5d7a_3c41);

/// The id of `event`, as far as the event itself names what is stored.
pub(super) fn of(event: &WebhookEvent) -> Uuid {
	debug_assert!(
		!matches!(event, WebhookEvent::MessageReceived { .. }),
		"a received message is posted with notify_received, which names it by its bytes"
	);
	let queued = |name: &str, spool_id: &Uuid, recipient: &str| {
		derived(&[name.as_bytes(), spool_id.as_bytes(), recipient.as_bytes()])
	};
	let day = |name: &str, report: &crate::queue::warmup::WarmupReport| {
		derived(&[
			name.as_bytes(),
			report.group.as_bytes(),
			report.day.as_bytes(),
		])
	};
	match event {
		WebhookEvent::DeliveryFailed {
			spool_id: Some(spool_id),
			recipient,
			..
		} => queued("delivery_failed", spool_id, recipient),
		WebhookEvent::Delivered {
			spool_id,
			recipient,
			..
		} => queued("delivered", spool_id, recipient),
		WebhookEvent::Delayed {
			spool_id,
			recipient,
			..
		} => queued("delayed", spool_id, recipient),
		WebhookEvent::Suppressed {
			spool_id,
			recipient,
			..
		} => queued("suppressed", spool_id, recipient),
		WebhookEvent::Canceled {
			spool_id,
			recipient,
			..
		} => queued("canceled", spool_id, recipient),
		WebhookEvent::WarmupOk(report) => day("warmup.ok", report),
		WebhookEvent::WarmupHeld(report) => day("warmup.held", report),
		WebhookEvent::WarmupBackoff(report) => day("warmup.backoff", report),
		// A received message is named by its bytes, which the event does not
		// carry: see [`received`].
		WebhookEvent::MessageReceived { .. }
		| WebhookEvent::DeliveryFailed { spool_id: None, .. }
		| WebhookEvent::MetricAlert { .. }
		| WebhookEvent::OwnIpBlocklisted { .. }
		| WebhookEvent::DkimRotationFailed { .. }
		| WebhookEvent::OutboundVirus { .. }
		| WebhookEvent::DnsblZonePaused { .. }
		| WebhookEvent::DnsblZoneResumed { .. }
		| WebhookEvent::Test { .. } => Uuid::now_v7(),
	}
}

/// The id of the `message_received` of `account` for the message from `from`
/// whose bytes hash to `digest`.
pub(super) fn received(account: &str, from: &str, digest: &[u8; 32]) -> Uuid {
	derived(&[
		b"message_received",
		account.as_bytes(),
		from.as_bytes(),
		digest,
	])
}

fn derived(parts: &[&[u8]]) -> Uuid {
	let mut input = NAMESPACE.as_bytes().to_vec();
	for part in parts {
		input.extend_from_slice(&(part.len() as u64).to_be_bytes());
		input.extend_from_slice(part);
	}
	let digest = crate::evidence::record::sha256(&input);
	let mut bytes = [0u8; 16];
	bytes.copy_from_slice(&digest[..16]);
	bytes[6] = (bytes[6] & 0x0f) | 0x80;
	bytes[8] = (bytes[8] & 0x3f) | 0x80;
	Uuid::from_bytes(bytes)
}

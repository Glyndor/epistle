//! A message that asks for more than a relay offers, while the relay is being
//! tried again after it refused `AUTH`: it settles alone and holds up no other.

use std::collections::BTreeMap;

use super::relay_refusal::{ACCEPTED, REFUSED, queue, rule, start, states, worker};
use super::*;
use crate::smtp::session::AcceptedMessage;
use crate::storage::{RecipientState, RecipientStatus};

/// Queue a message that asks for REQUIRETLS, which the test relay does not
/// offer.
fn queue_requiring_tls(spool: &FsSpool) -> u64 {
	let id = spool
		.store(
			&AcceptedMessage {
				reverse_path: "alice@sender.example".into(),
				recipients: vec!["bob@remote.example".to_string()],
				data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
				require_tls: true,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			None,
			&BTreeMap::new(),
		)
		.expect("store");
	id.get_timestamp().expect("v7").to_unix().0 + 1
}

/// The state of the only message left.
fn left(worker: &Worker) -> RecipientState {
	let mut states = states(worker);
	assert_eq!(states.len(), 1, "{states:?}");
	states.remove(0)
}

#[tokio::test]
async fn a_message_the_relay_cannot_take_does_not_keep_the_hold() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let mut rule = rule(port, true);
	rule.starttls = Some(true);
	let (worker, _, _) = worker(dir.path(), rule, 0);
	let mut now = queue_requiring_tls(&worker.spool);

	for round in 1..=3 {
		relay.lock().expect("relay").auth = REFUSED.into();
		now = now.max(queue(&worker.spool, "body"));
		worker.set_now(now);
		worker.pass().await.expect("pass");

		relay.lock().expect("relay").auth = ACCEPTED.into();
		now = states(&worker)
			.iter()
			.fold(now, |now, state| now.max(state.next_attempt));
		worker.set_now(now);
		worker.pass().await.expect("pass");
		worker.pass().await.expect("pass");

		assert_eq!(relay.lock().expect("relay").delivered, round);
		let state = left(&worker);
		assert_eq!(state.status, RecipientStatus::Pending);
		assert_eq!(state.auth_relay, None);
		assert!(
			state
				.last_error
				.as_deref()
				.is_some_and(|reason| reason.contains(".7.30 ")),
			"{state:?}"
		);
		now = now.max(state.next_attempt);
	}
}

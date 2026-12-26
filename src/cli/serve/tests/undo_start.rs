//! The start of `serve` does not wait for the recovery of held submissions: the
//! listeners are spawned after `undo::start` returns, and the recovery runs
//! beside them. A recovery held up in the sink is the slow case: the start has
//! returned, and the listeners are bound, while the release waits.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::super::undo;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MemorySink, MessageSink, SinkError, Submission};
use crate::storage::MessageCrypto;
use crate::storage::undo::{Held, NoticeStyle, Releaser, UndoStore};

/// A sink whose publication of a recovered release waits until the test opens
/// the gate; everything else goes to the inner sink.
struct Gated {
	inner: Arc<dyn MessageSink>,
	open: Arc<(Mutex<bool>, Condvar)>,
	entered: Arc<AtomicBool>,
}

impl MessageSink for Gated {
	fn deliver(&self, message: AcceptedMessage) -> Result<(), SinkError> {
		self.inner.deliver(message)
	}

	fn submit_released(
		&self,
		message: AcceptedMessage,
		queue_id: uuid::Uuid,
		account: &str,
		submission: &Submission,
		served: &mut Vec<String>,
	) -> Result<(), SinkError> {
		self.inner
			.submit_released(message, queue_id, account, submission, served)
	}

	fn publish_released(&self, queue_id: uuid::Uuid) -> Result<(), SinkError> {
		self.entered.store(true, Ordering::SeqCst);
		let (lock, wake) = &*self.open;
		let mut opened = lock.lock().unwrap_or_else(|error| error.into_inner());
		while !*opened {
			opened = wake.wait(opened).unwrap_or_else(|error| error.into_inner());
		}
		drop(opened);
		self.inner.publish_released(queue_id)
	}

	fn discard_released(&self, queue_id: uuid::Uuid) -> Result<(), SinkError> {
		self.inner.discard_released(queue_id)
	}
}

/// A held submission of alice that was due long ago.
fn held(id: uuid::Uuid) -> Held {
	Held {
		id,
		account: "alice".to_string(),
		account_id: None,
		accepted_at: 0,
		release_at: 1,
		message: AcceptedMessage {
			reverse_path: "alice@example.org".to_string(),
			recipients: vec!["bob@elsewhere.example".to_string()],
			data: b"Subject: held\r\n\r\nheld\r\n".to_vec(),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: true,
			no_dsn: Vec::new(),
		},
		submission: Submission::default(),
		served: Vec::new(),
		attempts: 0,
	}
}

/// Poll `done` for up to ten seconds.
async fn wait_until(mut done: impl FnMut() -> bool) -> bool {
	let until = Instant::now() + Duration::from_secs(10);
	while Instant::now() < until {
		if done() {
			return true;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	false
}

#[tokio::test(flavor = "multi_thread")]
async fn the_start_returns_while_a_recovered_release_waits_in_the_sink() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = Arc::new(UndoStore::open(dir.path(), MessageCrypto::disabled()).expect("store"));
	store
		.hold(&held(uuid::Uuid::now_v7()))
		.expect("the submission is held");
	// What an earlier process left claimed, and handed on before it died.
	let due = store.due(u64::MAX).expect("due");
	let claimed = store
		.claim(&due[0])
		.expect("claim")
		.expect("the held submission");
	let inner: Arc<dyn MessageSink> = Arc::new(MemorySink::new());
	inner
		.submit_released(
			claimed.message.clone(),
			claimed.id,
			&claimed.account,
			&claimed.submission,
			&mut Vec::new(),
		)
		.expect("handed on");

	let open = Arc::new((Mutex::new(false), Condvar::new()));
	let entered = Arc::new(AtomicBool::new(false));
	let gated: Arc<dyn MessageSink> = Arc::new(Gated {
		inner,
		open: Arc::clone(&open),
		entered: Arc::clone(&entered),
	});
	let releaser = Arc::new(Releaser::new(
		Arc::clone(&store),
		gated,
		NoticeStyle {
			hostname: "mail.example.org".to_string(),
			auto_submitted: true,
			auto_response_suppress: true,
		},
	));

	// The listeners are spawned after this returns: nothing here waits for the
	// recovery.
	undo::start(releaser);

	assert!(
		wait_until(|| entered.load(Ordering::SeqCst)).await,
		"the recovery never reached the sink"
	);
	assert_eq!(
		store.held_by("alice", None).expect("count"),
		1,
		"the release is still waiting, and the start did not wait for it"
	);
	{
		let (lock, wake) = &*open;
		*lock.lock().unwrap_or_else(|error| error.into_inner()) = true;
		wake.notify_all();
	}
	assert!(
		wait_until(|| store.held_by("alice", None).is_ok_and(|held| held == 0)).await,
		"the recovery did not finish once the sink answered"
	);
}

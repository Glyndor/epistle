//! A connection slot covers the signing it started, not only the exchange
//! that asked for it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::dkim::test_support::GOLDEN;
use crate::dkim::{HeaderBlock, Refusal};

const FIXED: &str = "DKIM-Signature: v=1; fixed\r\n";

/// A key holder that signs only once the test lets go of the other end.
struct Gated {
	calls: AtomicUsize,
	gate: Mutex<mpsc::Receiver<()>>,
}

impl KeyHolder for Gated {
	fn sign_block(&self, _domain: &str, _block: &HeaderBlock) -> Result<String, Refusal> {
		self.calls.fetch_add(1, Ordering::SeqCst);
		let _ = self.gate.lock().expect("gate").recv();
		Ok(FIXED.into())
	}
}

#[tokio::test]
async fn a_slot_stays_taken_while_the_signing_it_started_runs() {
	let (release, gate) = mpsc::channel();
	let holder = Arc::new(Gated {
		calls: AtomicUsize::new(0),
		gate: Mutex::new(gate),
	});
	let running = start(
		SignerServer::new(holder.clone())
			.with_deadline(Duration::from_millis(200))
			.with_max_connections(1),
	);
	let client = RemoteSigner::new(&running.socket);
	let raw = GOLDEN[0].0.as_bytes();

	// Cut off at the deadline, with the signing still running.
	assert!(client.sign("example.org", raw).await.is_err());
	assert!(client.sign("example.org", raw).await.is_err());
	assert_eq!(holder.calls.load(Ordering::SeqCst), 1);

	drop(release);
	let signed = tokio::time::timeout(Duration::from_secs(10), async {
		loop {
			if let Ok(fields) = client.sign("example.org", raw).await {
				break fields;
			}
			tokio::task::yield_now().await;
		}
	})
	.await
	.expect("the slot is free once the signing ended");
	assert_eq!(signed, FIXED);
}

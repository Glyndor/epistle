//! Queuing a report syncs files and can wait for a delivery lock: it may not
//! hold the worker the listeners share.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::base::{build_sender, dns_with_dmarc, sample_record};
use super::*;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::SinkError;
use crate::util::blocking::runtime_goes_on;

/// Counts the reports queued while the runtime went on.
#[derive(Default)]
struct Probe(AtomicUsize);

impl MessageSink for Probe {
	fn deliver(&self, _message: AcceptedMessage) -> Result<(), SinkError> {
		if runtime_goes_on() {
			self.0.fetch_add(1, Ordering::SeqCst);
		}
		Ok(())
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn queuing_a_report_leaves_the_worker_free() {
	let dir = tempfile::tempdir().expect("tempdir");
	record_delivery(dir.path(), "20240101", &sample_record("example.org"));
	let data_dir = dir.path().to_path_buf();
	// The flush runs on the worker, not on the thread that drives the test.
	let queued = tokio::spawn(async move {
		let dns = dns_with_dmarc("example.org", "reject");
		let sink = Probe::default();
		flush_pending(&build_sender(&data_dir, &dns, &sink), "20240102").await;
		sink.0.load(Ordering::SeqCst)
	})
	.await
	.expect("flush");
	assert_eq!(queued, 1);
}

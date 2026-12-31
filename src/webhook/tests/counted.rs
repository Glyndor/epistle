//! An event posted to several endpoints is counted once, when each of them
//! has its outcome.

use std::sync::Arc;

use uuid::Uuid;

use crate::webhook::waiting::{Event, Waiting};

/// The counters and the shares of one event two endpoints were asked to take.
fn two_waiting() -> (Arc<crate::metrics::Metrics>, Waiting, Waiting) {
	let metrics = Arc::new(crate::metrics::Metrics::new());
	let event = Event::new(Some(metrics.clone()), Uuid::nil(), 2);
	let first = Waiting::new(Arc::clone(&event));
	(metrics, first, Waiting::new(event))
}

#[track_caller]
fn assert_counted(metrics: &crate::metrics::Metrics, sent: u64, failed: u64) {
	let rendered = metrics.render();
	for line in [
		format!("mail_webhook_sent_total {sent}\n"),
		format!("mail_webhook_failed_total {failed}\n"),
	] {
		assert!(rendered.contains(&line), "{rendered}");
	}
}

#[test]
fn an_event_taken_by_one_endpoint_and_refused_by_another_is_counted_once_as_failed() {
	let (metrics, taken, refused) = two_waiting();
	taken.settle(true);
	// Nothing is counted before every endpoint had its outcome.
	assert_counted(&metrics, 0, 0);
	refused.settle(false);
	assert_counted(&metrics, 0, 1);
}

#[test]
fn an_endpoint_that_stops_waiting_counts_the_event_once() {
	let (metrics, taken, stopped) = two_waiting();
	taken.settle(true);
	drop(stopped);
	assert_counted(&metrics, 0, 1);
}

#[test]
fn an_event_every_endpoint_took_is_counted_once_as_sent() {
	let (metrics, first, second) = two_waiting();
	first.settle(true);
	second.settle(true);
	assert_counted(&metrics, 1, 0);
}

#[test]
fn an_endpoint_whose_task_panics_counts_the_event_once_as_failed() {
	let (metrics, taken, panicking) = two_waiting();
	taken.settle(true);
	let task = std::thread::spawn(move || {
		let _held = panicking;
		panic!("the post failed");
	});
	assert!(task.join().is_err());
	assert_counted(&metrics, 0, 1);
}

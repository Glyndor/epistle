//! The places of the password derivations: a request past them and their line
//! is refused, one in line takes the next free place, and one that gives up
//! its wait gives its line place back.

use std::sync::Arc;
use std::time::Duration;

use super::super::auth::PasswordGate;

#[tokio::test]
async fn a_derivation_past_the_line_is_refused_and_a_queued_one_takes_the_place_freed() {
	let gate = Arc::new(PasswordGate::new(1, 1));
	let held = gate.enter().await.expect("the first place is free");
	let queued = tokio::spawn({
		let gate = Arc::clone(&gate);
		async move { gate.enter().await.is_some() }
	});
	while gate.waiting() == 0 {
		tokio::task::yield_now().await;
	}
	assert!(
		gate.enter().await.is_none(),
		"the line holds one request and the next is refused"
	);
	drop(held);
	assert!(queued.await.expect("the queued request ends"));
	assert_eq!(gate.waiting(), 0);
}

#[tokio::test]
async fn a_request_that_gives_up_its_wait_gives_its_line_place_back() {
	let gate = PasswordGate::new(0, 1);
	let waited = tokio::time::timeout(Duration::from_millis(10), gate.enter()).await;
	assert!(
		waited.is_err(),
		"no place is ever free, so the request waits"
	);
	assert_eq!(gate.waiting(), 0);
}

#[tokio::test]
async fn with_no_place_and_no_line_every_request_is_refused_at_once() {
	let gate = PasswordGate::new(0, 0);
	assert!(gate.enter().await.is_none());
	assert_eq!(gate.waiting(), 0);
}

#[tokio::test(start_paused = true)]
async fn work_that_started_is_awaited_to_its_end_and_its_result_is_the_answer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = crate::api::tests::base::test_state(dir.path(), 0).with_password_gate(1, 4);
	let place = state.hold_password_place().await;
	let (started, running) = tokio::sync::oneshot::channel();
	let (release, released) = std::sync::mpsc::channel::<()>();
	let task = tokio::spawn({
		let state = state.clone();
		async move {
			state
				.gated_blocking(move |_| {
					started.send(()).expect("started");
					released.recv().expect("released");
					7
				})
				.await
				.ok()
		}
	});
	while state.password_line_waiting() == 0 {
		tokio::task::yield_now().await;
	}

	// The wait uses nearly all its allowance, and the work runs far past it.
	tokio::time::advance(Duration::from_secs(29)).await;
	drop(place);
	running.await.expect("running");
	tokio::time::advance(Duration::from_secs(120)).await;
	for _ in 0..10 {
		tokio::task::yield_now().await;
	}
	release.send(()).expect("release");

	assert_eq!(task.await.expect("join"), Some(7));
}

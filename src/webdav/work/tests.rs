use super::*;

#[tokio::test]
async fn an_abandoned_job_keeps_its_place_until_it_ends_and_the_excess_is_refused() {
	let gate = PasswordGate::new(1, 0);
	let (started_tx, started) = tokio::sync::oneshot::channel();
	let (release, held) = std::sync::mpsc::channel::<()>();
	{
		let job = run(&gate, WAIT, move || {
			let _ = started_tx.send(());
			let _ = held.recv();
		});
		tokio::select! {
			_ = job => panic!("the job is held"),
			_ = started => {}
		}
	}
	assert_eq!(gate.free(), 0);
	assert_eq!(run(&gate, WAIT, || ()).await, Err(Refused::Busy));
	release.send(()).expect("job alive");
	while gate.free() == 0 {
		tokio::task::yield_now().await;
	}
	assert_eq!(run(&gate, WAIT, || 7).await, Ok(7));
}

#[tokio::test]
async fn a_job_past_its_deadline_answers_busy_and_keeps_its_place_until_it_ends() {
	let gate = PasswordGate::new(1, 0);
	let (release, held) = std::sync::mpsc::channel::<()>();
	let got = run(&gate, Duration::from_millis(50), move || {
		let _ = held.recv();
	})
	.await;
	assert_eq!(got, Err(Refused::Busy));
	assert_eq!(gate.free(), 0);
	release.send(()).expect("job alive");
	while gate.free() == 0 {
		tokio::task::yield_now().await;
	}
}

#[test]
fn a_full_server_answers_503_with_retry_after() {
	let response = Refused::Busy.response();
	assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
	assert!(response.headers().contains_key(header::RETRY_AFTER));
}

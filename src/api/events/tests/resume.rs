//! Resuming with `Last-Event-ID`.

use std::time::Duration;

use super::base::{ADMIN, QUIET, SOON, app, enqueue, fast, settle, state, stream, suppress};

const ALL: [&str; 6] = [
	"accounts",
	"deliveries",
	"domains",
	"queue",
	"status",
	"suppression",
];

fn sorted(mut names: Vec<String>) -> Vec<String> {
	names.sort();
	names
}

#[tokio::test]
async fn a_reconnect_replays_only_what_came_after_the_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	// A second stream keeps the sampler running while the first is away.
	let mut keeper = stream(&app, ADMIN, None).await;
	let mut first = stream(&app, ADMIN, None).await;
	settle().await;
	suppress(dir.path(), "a@elsewhere.example");
	let seen = first.event(SOON).await.expect("a suppression event");
	assert_eq!(seen.event.as_deref(), Some("suppression"));
	let id = seen.id.expect("every event has an id");
	drop(first);
	enqueue(&state, "alice@a.example", "someone@elsewhere.example");
	// The keeper saw both; wait until the queue change is in the ring.
	let told = keeper.names(QUIET * 2).await;
	assert!(told.iter().any(|name| name == "queue"), "{told:?}");
	let mut back = stream(&app, ADMIN, Some(&id)).await;
	let replayed = back.collect(QUIET).await;
	let names = sorted(replayed.iter().filter_map(|f| f.event.clone()).collect());
	assert_eq!(names, ["queue", "status"], "only what followed {id}");
	for frame in replayed {
		let replayed_id = frame.id.expect("id");
		assert_ne!(replayed_id, id, "the id the client sent is not sent back");
		assert!(uuid::Uuid::parse_str(&replayed_id).is_ok(), "{replayed_id}");
	}
}

#[tokio::test]
async fn a_reconnect_with_nothing_missed_gets_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	let mut keeper = stream(&app, ADMIN, None).await;
	let mut first = stream(&app, ADMIN, None).await;
	settle().await;
	suppress(dir.path(), "a@elsewhere.example");
	let id = first.event(SOON).await.expect("event").id.expect("id");
	assert!(!keeper.names(QUIET).await.is_empty());
	let mut back = stream(&app, ADMIN, Some(&id)).await;
	assert!(back.names(QUIET).await.is_empty());
}

#[tokio::test]
async fn an_id_from_before_nobody_listened_means_refetch_everything() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	let mut first = stream(&app, ADMIN, None).await;
	settle().await;
	suppress(dir.path(), "a@elsewhere.example");
	let id = first.event(SOON).await.expect("event").id.expect("id");
	drop(first);
	let deadline = tokio::time::Instant::now() + SOON;
	while state.events().is_sampling() {
		assert!(
			tokio::time::Instant::now() < deadline,
			"sampler kept running"
		);
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
	// Changes made now are seen by no one: the ring has a hole.
	enqueue(&state, "alice@a.example", "someone@elsewhere.example");
	let mut back = stream(&app, ADMIN, Some(&id)).await;
	assert_eq!(sorted(back.names(QUIET).await), ALL);
}

#[tokio::test]
async fn an_id_the_server_cannot_replay_means_refetch_everything() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	let mut keeper = stream(&app, ADMIN, None).await;
	settle().await;
	suppress(dir.path(), "a@elsewhere.example");
	let id = keeper.event(SOON).await.expect("event").id.expect("id");
	for forged in [
		"garbage".to_string(),
		String::new(),
		// The form ids had before they were UUIDs.
		"1792346437.12".to_string(),
		format!("1792346437.{}", id.len()),
		// A UUID this hub never sent.
		uuid::Uuid::now_v7().to_string(),
		uuid::Uuid::nil().to_string(),
		format!("{id}0"),
	] {
		let mut back = stream(&app, ADMIN, Some(&forged)).await;
		assert_eq!(sorted(back.names(QUIET).await), ALL, "id {forged:?}");
	}
}

#[tokio::test]
async fn a_fresh_stream_is_told_nothing_that_came_before_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	let mut keeper = stream(&app, ADMIN, None).await;
	settle().await;
	suppress(dir.path(), "a@elsewhere.example");
	assert!(!keeper.names(QUIET).await.is_empty());
	let mut fresh = stream(&app, ADMIN, None).await;
	assert!(fresh.names(QUIET).await.is_empty());
}

#[tokio::test]
async fn event_ids_are_distinct_v7_uuids() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	let mut reader = stream(&app, ADMIN, None).await;
	settle().await;
	suppress(dir.path(), "a@elsewhere.example");
	let first = reader.event(SOON).await.expect("event");
	enqueue(&state, "alice@a.example", "someone@elsewhere.example");
	let rest = reader.collect(QUIET * 2).await;
	let mut seen = std::collections::BTreeSet::new();
	for frame in std::iter::once(first).chain(rest) {
		let id = frame.id.expect("id");
		let parsed = uuid::Uuid::parse_str(&id).expect("a uuid");
		assert_eq!(parsed.get_version_num(), 7, "{id}");
		assert!(seen.insert(parsed), "an id was sent twice: {id}");
	}
	assert!(seen.len() >= 2, "{seen:?}");
}

#[tokio::test]
async fn an_id_another_hub_sent_never_resumes_this_one() {
	// Two servers started in the same second used to share the part of the id
	// that named the run. Each hub now mints its own ids, so one hub's id is
	// unknown to the other even when both saw the same change.
	let (dir_a, dir_b) = (
		tempfile::tempdir().expect("tempdir"),
		tempfile::tempdir().expect("tempdir"),
	);
	let (state_a, state_b) = (state(dir_a.path(), fast()), state(dir_b.path(), fast()));
	let (app_a, app_b) = (app(&state_a), app(&state_b));
	let mut first_a = stream(&app_a, ADMIN, None).await;
	let mut keeper_b = stream(&app_b, ADMIN, None).await;
	settle().await;
	suppress(dir_a.path(), "a@elsewhere.example");
	suppress(dir_b.path(), "a@elsewhere.example");
	let id_a = first_a.event(SOON).await.expect("event").id.expect("id");
	let id_b = keeper_b.event(SOON).await.expect("event").id.expect("id");
	assert_ne!(id_a, id_b, "two hubs minted the same id");
	let mut back = stream(&app_b, ADMIN, Some(&id_a)).await;
	assert_eq!(sorted(back.names(QUIET).await), ALL);
	// Its own id still resumes it.
	let mut own = stream(&app_b, ADMIN, Some(&id_b)).await;
	assert!(own.names(QUIET).await.is_empty());
}

#[tokio::test]
async fn only_the_last_event_of_a_refetch_can_be_resumed_from() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let app = app(&state);
	let mut keeper = stream(&app, ADMIN, None).await;
	settle().await;
	// With nothing in the ring the checkpoint is the ring's own marker.
	let mut empty = stream(&app, ADMIN, Some("not-an-id")).await;
	let frames = empty.collect(QUIET).await;
	// A key holds a few streams at once; the ones done with are let go.
	drop(empty);
	assert_eq!(frames.len(), ALL.len(), "{frames:?}");
	let ids: Vec<String> = frames.iter().filter_map(|f| f.id.clone()).collect();
	let checkpoint = ids.last().expect("an id").clone();
	assert_eq!(
		uuid::Uuid::parse_str(&checkpoint)
			.expect("uuid")
			.get_version_num(),
		7
	);
	let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
	assert_eq!(distinct.len(), ids.len(), "one id per event");
	// Completing the batch lets the client resume: nothing was missed.
	let mut again = stream(&app, ADMIN, Some(&checkpoint)).await;
	assert!(again.names(QUIET).await.is_empty());
	drop(again);
	// An interruption after any earlier event gets the whole set again.
	for early in &ids[..ids.len() - 1] {
		let mut back = stream(&app, ADMIN, Some(early)).await;
		assert_eq!(sorted(back.names(QUIET).await), ALL, "after {early}");
	}
	// With a notification held, the checkpoint is that notification's id.
	suppress(dir.path(), "a@elsewhere.example");
	assert!(!keeper.names(QUIET).await.is_empty());
	let mut held = stream(&app, ADMIN, Some("not-an-id")).await;
	let frames = held.collect(QUIET).await;
	drop(held);
	let tail = frames.last().and_then(|f| f.id.clone()).expect("id");
	assert_eq!(
		Some(tail.clone()),
		state
			.events()
			.held_ids()
			.last()
			.map(|(_, id)| id.to_string())
	);
	let mut resumed = stream(&app, ADMIN, Some(&tail)).await;
	assert!(resumed.names(QUIET).await.is_empty(), "nothing was missed");
	drop(resumed);
	// What is published after the checkpoint is replayed.
	enqueue(&state, "alice@a.example", "someone@elsewhere.example");
	assert!(!keeper.names(QUIET * 2).await.is_empty());
	let mut after = stream(&app, ADMIN, Some(&tail)).await;
	let names = sorted(after.names(QUIET).await);
	assert_eq!(names, ["queue", "status"]);
}

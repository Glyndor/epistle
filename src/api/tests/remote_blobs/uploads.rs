//! An upload to a remote store: what a failed write leaves and what it charges,
//! when an upload is refused for now, and what a client that leaves gives back.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use axum::http::StatusCode;

use super::{QUOTA, alice, remote, state, until, upload};
use crate::api::router;
use crate::storage::blob_usage::known_bytes;

#[tokio::test]
async fn a_payload_write_that_stored_part_of_it_leaves_nothing_and_no_charge() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = remote(true, true);
	store.fail_payload_halfway();
	let app = router(state(dir.path(), Arc::clone(&store), QUOTA));

	let (status, body) = upload(&app, 1000).await;

	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
	assert_eq!(store.stored(), 0, "the part that landed is removed");
	assert_eq!(
		known_bytes(dir.path(), &alice()),
		0,
		"nothing is charged for it"
	);
}

#[tokio::test]
async fn a_failed_write_whose_removal_also_fails_keeps_its_charge() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = remote(true, true);
	store.fail_type_writes();
	store.fail_deletes();
	let app = router(state(dir.path(), Arc::clone(&store), QUOTA));

	let (status, body) = upload(&app, 1000).await;

	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
	assert!(
		known_bytes(dir.path(), &alice()) >= 1000,
		"the payload that may be stored stays charged"
	);
}

#[tokio::test(start_paused = true)]
async fn an_upload_is_refused_for_now_until_the_first_listing_of_the_store_ends() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = remote(false, true);
	let app = router(state(dir.path(), Arc::clone(&store), QUOTA));

	let (status, body) = upload(&app, 10).await;
	assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
	assert_eq!(
		crate::smtp::quota::reserved_bytes(dir.path(), "alice"),
		0,
		"no reservation is held for the refused upload"
	);

	store.let_listings_end(100);
	let (status, body) = upload(&app, 10).await;
	assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_the_client_leaves_gives_back_its_reservation_and_its_slot() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = remote(true, false);
	let app = router(state(dir.path(), Arc::clone(&store), QUOTA));
	let request = tokio::spawn({
		let app = app.clone();
		async move { upload(&app, 1000).await }
	});
	until(|| store.puts_waiting.load(SeqCst) > 0).await;

	request.abort();
	let _ = request.await;
	assert!(
		crate::smtp::quota::reserved_bytes(dir.path(), "alice") > 0,
		"the reservation is held while the write runs"
	);
	store.puts.add_permits(100);
	until(|| crate::smtp::quota::reserved_bytes(dir.path(), "alice") == 0).await;
	assert!(
		known_bytes(dir.path(), &alice()) >= 1000,
		"the write is charged whole"
	);

	// Four slots: all four uploads are admitted only if the one left was given back.
	let uploads: Vec<_> = (0..4)
		.map(|_| {
			let app = app.clone();
			tokio::spawn(async move { upload(&app, 10).await.0 })
		})
		.collect();
	for upload in uploads {
		assert_eq!(upload.await.expect("task"), StatusCode::OK);
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_cannot_be_recorded_in_the_ledger_stores_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = remote(true, true);
	let app = router(state(dir.path(), Arc::clone(&store), QUOTA));
	let (status, body) = upload(&app, 10).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let stored = store.stored();
	let known = known_bytes(dir.path(), &alice());
	let lock = crate::api::jmap::blob_path::account_dir(dir.path(), &alice())
		.expect("account dir")
		.join(".remote-usage.lock");
	let held = crate::storage::lock::FileLock::acquire(&lock).expect("hold the ledger lock");

	let (status, body) = upload(&app, 1000).await;

	drop(held);
	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
	assert_eq!(
		body["type"], "urn:ietf:params:jmap:error:serverFail",
		"{body}"
	);
	assert_eq!(body["detail"], "cannot store blob", "{body}");
	assert_eq!(store.stored(), stored, "no object is written");
	assert_eq!(
		known_bytes(dir.path(), &alice()),
		known,
		"no intent is left"
	);
}

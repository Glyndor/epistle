use super::base::{TOKEN, test_state};
use super::jmap_upload_quota::add_carol;
use super::numbered::jmap_d::post_raw;
use super::router;
use axum::http::StatusCode;

/// The accounts file locked by a thread of its own. The lock-order guard
/// follows each thread's locks, and the upload under test runs on the test's
/// thread, so the test must not hold the lock there.
struct AccountsLocked {
	release: std::sync::mpsc::Sender<()>,
	holder: std::thread::JoinHandle<()>,
}

impl AccountsLocked {
	fn take(data_dir: &std::path::Path) -> Self {
		let path = crate::storage::locked::lock_path(&data_dir.join("accounts.toml"));
		let (taken, ready) = std::sync::mpsc::channel::<()>();
		let (release, released) = std::sync::mpsc::channel::<()>();
		let holder = std::thread::spawn(move || {
			let lock = crate::storage::lock::FileLock::acquire(&path)
				.expect("the lock of accounts.toml is taken");
			let _ = taken.send(());
			let _ = released.recv();
			drop(lock);
		});
		ready.recv().expect("the holder took the lock");
		Self { release, holder }
	}

	fn release(self) {
		let _ = self.release.send(());
		self.holder.join().expect("the holder ends");
	}
}

/// An upload of 1000 bytes to carol, stopped at its claim while the accounts
/// file is locked, then let on to its answer, which is returned.
async fn upload_while_accounts_locked(
	app: &axum::Router,
	data_dir: &std::path::Path,
) -> StatusCode {
	let mut paused = crate::pause::hold("blob_put_claimed", &data_dir.display().to_string());
	let request = {
		let app = app.clone();
		tokio::spawn(async move {
			post_raw(
				&app,
				"/jmap/upload/carol",
				Some(TOKEN.as_str()),
				Some("application/octet-stream"),
				&[9u8; 1000],
			)
			.await
		})
	};
	assert!(paused.reached().await, "the second write reached its claim");
	let locked = AccountsLocked::take(data_dir);
	drop(paused);
	let (status, _) = request.await.expect("the request ends");
	locked.release();
	status
}

/// An upload whose accounts file stays locked past the bounded wait is
/// refused with 500, not 404: the account may be alive and the client tries
/// again. Only this upload's blob is removed. The older blob and the marker of
/// the account stay.
#[tokio::test]
async fn an_upload_whose_accounts_stay_locked_is_refused_and_keeps_the_older_blob() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_quota(100_000);
	add_carol(&state);
	let app = router(state.clone());
	let (status, _) = post_raw(
		&app,
		"/jmap/upload/carol",
		Some(TOKEN.as_str()),
		Some("application/octet-stream"),
		&[7u8; 1000],
	)
	.await;
	assert_eq!(status, StatusCode::OK, "the older blob is stored");
	let owner =
		crate::storage::BlobAccount::new_with_id("carol", state.store().account_id("carol"))
			.expect("carol");
	let older = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert_eq!(older.len(), 1, "{older:?}");
	let older_id = older[0].0;

	let status = upload_while_accounts_locked(&app, dir.path()).await;
	assert_eq!(
		status,
		StatusCode::INTERNAL_SERVER_ERROR,
		"a locked accounts file refuses the upload"
	);
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert_eq!(ids.len(), 1, "only the older blob is left: {ids:?}");
	assert_eq!(ids[0].0, older_id, "the blob left is the older one");
	let backend = state.blob_backend();
	assert_eq!(
		backend
			.get(&owner, older_id, "")
			.await
			.expect("read")
			.map(|b| (b.len(), b[0])),
		Some((1000, 7)),
		"the older blob reads whole"
	);
	let marker = crate::api::jmap::blob_path::account_dir(dir.path(), &owner)
		.expect("the partition")
		.join(crate::api::jmap::blob_path::PARTITION_ID);
	assert_eq!(
		crate::api::jmap::blob_path::read_id_file(&marker).expect("read the marker"),
		owner.id(),
		"the marker of carol stays"
	);
}

/// The same refusal with no older blob: the new blob is gone, the marker of
/// the live account stays, and the next upload, once the accounts file is
/// free, is stored.
#[tokio::test]
async fn an_upload_whose_accounts_stay_locked_with_no_older_blob_keeps_the_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_quota(100_000);
	add_carol(&state);
	let app = router(state.clone());
	let owner =
		crate::storage::BlobAccount::new_with_id("carol", state.store().account_id("carol"))
			.expect("carol");

	let status = upload_while_accounts_locked(&app, dir.path()).await;
	assert_eq!(
		status,
		StatusCode::INTERNAL_SERVER_ERROR,
		"a locked accounts file refuses the upload"
	);
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert!(ids.is_empty(), "the new blob is gone: {ids:?}");
	let marker = crate::api::jmap::blob_path::account_dir(dir.path(), &owner)
		.expect("the partition")
		.join(crate::api::jmap::blob_path::PARTITION_ID);
	assert_eq!(
		crate::api::jmap::blob_path::read_id_file(&marker).expect("read the marker"),
		owner.id(),
		"the marker of the live account stays"
	);

	let (status, _) = post_raw(
		&app,
		"/jmap/upload/carol",
		Some(TOKEN.as_str()),
		Some("application/octet-stream"),
		&[5u8; 1000],
	)
	.await;
	assert_eq!(status, StatusCode::OK, "the next upload is stored");
}

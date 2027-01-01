//! Uploads and the quota of the account, with several requests at once.

use super::base::{TOKEN, test_state};
use super::numbered::jmap_d::post_raw;
use super::router;
use axum::http::StatusCode;
use std::sync::Arc;

/// Uploads of one account at the same moment cannot all pass the quota check:
/// the check and the write are one step. One round rarely overlaps the two
/// requests, so the test runs many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_at_the_same_time_stop_at_the_quota() {
	for round in 0..20 {
		let dir = tempfile::tempdir().expect("tempdir");
		std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
		let app = router(test_state(dir.path(), 0).with_quota(100));
		let mut set = tokio::task::JoinSet::new();
		for _ in 0..2 {
			let app = app.clone();
			set.spawn(async move {
				let request = axum::http::Request::builder()
					.method("POST")
					.uri("/jmap/upload/alice")
					.header(
						axum::http::header::AUTHORIZATION,
						format!("Bearer {}", TOKEN.as_str()),
					)
					.header(axum::http::header::CONTENT_TYPE, "application/octet-stream")
					.body(axum::body::Body::from(vec![1u8; 80]))
					.expect("request");
				tower::ServiceExt::oneshot(app, request)
					.await
					.expect("response")
					.status()
			});
		}
		let mut stored = 0;
		while let Some(status) = set.join_next().await {
			match status.expect("upload") {
				StatusCode::OK => stored += 1,
				StatusCode::INSUFFICIENT_STORAGE => {}
				other => panic!("unexpected {other}"),
			}
		}
		assert_eq!(
			stored, 1,
			"round {round}: a quota of 100 holds one blob of 80, not {stored}"
		);
	}
}

/// The quota counts the bytes recorded under the identifier the store gives
/// the account, even when the log map names another identifier for its name:
/// an upload over the quota is refused, not admitted against a usage of zero.
#[tokio::test]
async fn an_upload_over_the_quota_recorded_under_the_store_identifier_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = Arc::new(
		crate::directory_store::AccountStore::open(
			dir.path(),
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	store
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add alice");
	let owner = crate::storage::BlobAccount::new_with_id("alice", store.account_id("alice"))
		.expect("alice is a valid name");
	crate::storage::blob_usage::record(dir.path(), &owner, uuid::Uuid::now_v7(), 1000)
		.expect("record 1000 bytes of alice");
	crate::log_id::set_for_tests("alice", crate::directory_store::AccountId::new());
	let state = crate::api::ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.path().to_path_buf(),
		vec!["example.org".to_string()],
		store.clone(),
		crate::storage::FsSpool::open(dir.path()).expect("open spool"),
	)
	.with_directory(store.handle())
	.with_quota(500);
	let app = router(state);
	let (status, body) = post_raw(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("application/octet-stream"),
		&[1u8; 10],
	)
	.await;
	assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
	assert_eq!(body["limit"], "storage", "{body}");
}

/// An upload whose client goes away while its payload is being claimed keeps
/// its reservation until the write ends, and the blob is stored whole: the
/// write goes on in its own task once the request is gone.
#[tokio::test]
async fn an_upload_the_client_leaves_while_its_write_waits_is_stored_whole() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	let state = test_state(dir.path(), 0).with_quota(100_000);
	let app = router(state.clone());
	let mut paused = crate::pause::hold("blob_put_claimed", &dir.path().display().to_string());
	let request = {
		let app = app.clone();
		tokio::spawn(async move {
			post_raw(
				&app,
				"/jmap/upload/alice",
				Some(TOKEN.as_str()),
				Some("application/octet-stream"),
				&[7u8; 1000],
			)
			.await
		})
	};
	assert!(paused.reached().await, "the write reached its claim");
	let reserved = || crate::smtp::quota::reserved_bytes(dir.path(), "alice");
	request.abort();
	assert!(reserved() > 0, "the reservation went with the request");

	drop(paused);
	let started = std::time::Instant::now();
	while reserved() > 0 {
		assert!(
			started.elapsed() < std::time::Duration::from_secs(10),
			"reservation kept"
		);
		tokio::time::sleep(std::time::Duration::from_millis(5)).await;
	}

	let owner =
		crate::storage::BlobAccount::new_with_id("alice", state.store().account_id("alice"))
			.expect("alice is a valid name");
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert_eq!(ids.len(), 1, "{ids:?}");
	let id = ids[0].0;
	let backend = state.blob_backend();
	assert_eq!(
		backend
			.get(&owner, id, "")
			.await
			.expect("read")
			.map(|b| b.len()),
		Some(1000)
	);
	assert_eq!(
		backend.get(&owner, id, ".type").await.expect("read"),
		Some(b"application/octet-stream".to_vec())
	);
	assert_eq!(
		backend.get(&owner, id, ".owner").await.expect("read"),
		Some(b"alice".to_vec())
	);
	assert!(crate::api::jmap::account_usage_of(dir.path(), &owner, state.crypto()) >= 1000);
}

/// Adds carol, a dynamic account: only a dynamic account can be removed.
pub(super) fn add_carol(state: &crate::api::ApiState) {
	state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("carol is added");
}

/// An upload whose account is removed while its write waits at `point` is
/// refused, and leaves no blob and no marker under the identifier the account
/// had. The account made again under the same name uploads and reads its own
/// blob. `point` is "blob_put_entered" (the removal runs before the claim of
/// the partition) or "blob_put_claimed" (the removal runs after it).
async fn removed_while_its_write_waits_at(point: &'static str) {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("carol")).expect("mkdir");
	let state = test_state(dir.path(), 0).with_quota(100_000);
	add_carol(&state);
	let app = router(state.clone());
	let old_id = state.store().account_id("carol");
	let mut paused = crate::pause::hold(point, &dir.path().display().to_string());
	let request = {
		let app = app.clone();
		tokio::spawn(async move {
			post_raw(
				&app,
				"/jmap/upload/carol",
				Some(TOKEN.as_str()),
				Some("application/octet-stream"),
				&[7u8; 1000],
			)
			.await
		})
	};
	assert!(paused.reached().await, "the write reached its claim");

	let removal = crate::directory_store::remove_account(
		state.store(),
		state.spool(),
		dir.path(),
		"carol",
		crate::directory_store::QueuePolicy::Drain,
		None,
	)
	.await;
	assert!(
		removal.is_ok(),
		"the removal ends while the write waits: {removal:?}"
	);
	drop(paused);

	let (status, _) = request.await.expect("the request ends");
	assert_eq!(
		status,
		StatusCode::NOT_FOUND,
		"the removed account is refused"
	);
	let old = crate::storage::BlobAccount::new_with_id("carol", old_id).expect("carol");
	assert!(
		crate::api::jmap::blob_path::walk_account(dir.path(), &old).is_empty(),
		"no blob is left under the removed identifier"
	);
	let marker = crate::api::jmap::blob_path::account_dir(
		dir.path(),
		&crate::storage::BlobAccount::new("carol").expect("carol"),
	)
	.expect("account dir")
	.join(crate::api::jmap::blob_path::PARTITION_ID);
	assert_ne!(
		crate::api::jmap::blob_path::read_id_file(&marker).unwrap_or(None),
		old_id,
		"no marker with the removed identifier is left in the partition"
	);

	state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("carol is made again");
	let (status, _) = post_raw(
		&app,
		"/jmap/upload/carol",
		Some(TOKEN.as_str()),
		Some("application/octet-stream"),
		&[9u8; 1000],
	)
	.await;
	assert_eq!(status, StatusCode::OK, "the account made again uploads");
	let new = crate::storage::BlobAccount::new_with_id("carol", state.store().account_id("carol"))
		.expect("carol");
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &new);
	assert_eq!(ids.len(), 1, "{ids:?}");
	assert_eq!(
		state
			.blob_backend()
			.get(&new, ids[0].0, "")
			.await
			.expect("read")
			.map(|b| b.len()),
		Some(1000)
	);
}

/// The removal runs before the partition is claimed by the write: the claim
/// makes the partition and its marker again, and the look still refuses.
#[tokio::test]
async fn an_upload_whose_account_is_removed_before_its_claim_is_refused_and_leaves_nothing() {
	removed_while_its_write_waits_at("blob_put_entered").await;
}

/// The removal runs after the partition is claimed: the write fails when the
/// purge takes the partition away, and the refusal still leaves nothing.
#[tokio::test]
async fn an_upload_whose_account_is_removed_after_its_claim_is_refused_and_leaves_nothing() {
	removed_while_its_write_waits_at("blob_put_claimed").await;
}

/// An upload refused because its account is going leaves the blob stored
/// before it: only the blob of the refused write is removed, and the marker of
/// the account stays, since a blob is still held.
#[tokio::test]
async fn an_upload_refused_while_the_account_is_going_keeps_the_older_blob() {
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

	let mut paused = crate::pause::hold("blob_put_claimed", &dir.path().display().to_string());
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
	state
		.store()
		.reserve_removal_for_tests("carol", dir.path())
		.expect("the removal of carol is reserved");
	drop(paused);

	let (status, _) = request.await.expect("the request ends");
	assert_eq!(
		status,
		StatusCode::NOT_FOUND,
		"the account going is refused"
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
		.expect("account dir")
		.join(crate::api::jmap::blob_path::PARTITION_ID);
	assert_eq!(
		crate::api::jmap::blob_path::read_id_file(&marker).expect("marker"),
		owner.id(),
		"the marker stays while a blob is held"
	);
}

/// Two uploads that both end normally keep both blobs of the account, each
/// read back whole.
#[tokio::test]
async fn two_uploads_that_end_normally_keep_both_blobs() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_quota(100_000);
	add_carol(&state);
	let app = router(state.clone());
	for fill in [7u8, 9u8] {
		let (status, _) = post_raw(
			&app,
			"/jmap/upload/carol",
			Some(TOKEN.as_str()),
			Some("application/octet-stream"),
			&[fill; 1000],
		)
		.await;
		assert_eq!(status, StatusCode::OK, "the upload of {fill} is stored");
	}
	let owner =
		crate::storage::BlobAccount::new_with_id("carol", state.store().account_id("carol"))
			.expect("carol");
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert_eq!(ids.len(), 2, "{ids:?}");
	let backend = state.blob_backend();
	let mut read = Vec::new();
	for entry in &ids {
		let bytes = backend
			.get(&owner, entry.0, "")
			.await
			.expect("read")
			.expect("the blob is there");
		read.push((bytes.len(), bytes[0]));
	}
	read.sort_unstable();
	assert_eq!(read, vec![(1000, 7), (1000, 9)]);
}

/// While a write of carol waits at its claim, her addresses change and she
/// keeps her identifier: the upload is stored, and the blob stored before it
/// stays.
#[tokio::test]
async fn an_account_whose_addresses_change_while_its_write_waits_keeps_both_blobs() {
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
	let mut paused = crate::pause::hold("blob_put_claimed", &dir.path().display().to_string());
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
	assert!(paused.reached().await, "the write reached its claim");
	state
		.store()
		.add_address("carol", "carol.new@example.org")
		.expect("the address is added");
	drop(paused);

	let (status, _) = request.await.expect("the request ends");
	assert_eq!(status, StatusCode::OK, "the account keeps its identifier");
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert_eq!(ids.len(), 2, "both blobs stay: {ids:?}");
}

/// While a write of carol waits at its claim, `accounts.toml` stops being
/// readable. The look after the write keeps the blob: the upload is stored,
/// both blobs stay, and the marker of carol stays.
#[tokio::test]
async fn an_unreadable_accounts_file_after_a_write_keeps_the_blob_and_the_marker() {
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
	let accounts = dir.path().join("accounts.toml");
	let saved = std::fs::read(&accounts).expect("accounts.toml is read");
	let mut paused = crate::pause::hold("blob_put_claimed", &dir.path().display().to_string());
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
	assert!(paused.reached().await, "the write reached its claim");
	std::fs::write(&accounts, b"\x00 not = [ toml").expect("accounts.toml is broken");
	drop(paused);

	let (status, _) = request.await.expect("the request ends");
	std::fs::write(&accounts, &saved).expect("accounts.toml is put back");
	assert_eq!(
		status,
		StatusCode::OK,
		"a failed read of the accounts keeps the blob"
	);
	let ids = crate::api::jmap::blob_path::walk_account(dir.path(), &owner);
	assert_eq!(ids.len(), 2, "both blobs stay: {ids:?}");
	let marker = crate::api::jmap::blob_path::account_dir(dir.path(), &owner)
		.expect("account dir")
		.join(crate::api::jmap::blob_path::PARTITION_ID);
	assert_eq!(
		crate::api::jmap::blob_path::read_id_file(&marker).expect("marker"),
		owner.id(),
		"the marker stays"
	);
}

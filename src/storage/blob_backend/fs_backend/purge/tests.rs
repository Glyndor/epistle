//! A purge of the shared pool that fails part way is finished by the next one,
//! and a blob that records an identifier is not an id-less account's.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::super::FsBackend;
use super::*;
use crate::directory_store::AccountId;
use crate::storage::blob_backend::BlobBackend;

fn put(path: &Path, bytes: &[u8]) {
	std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
	std::fs::write(path, bytes).expect("write");
}

/// Where the payload of a planted blob and its `.owner` are: whether each is
/// in the shard rather than at the flat location.
const LAYOUTS: [(bool, bool); 3] = [(false, false), (false, true), (true, true)];

/// A shared blob of `alice` with its four files.
fn plant(data_dir: &Path, id: Uuid, holder: AccountId, layout: (bool, bool)) -> [PathBuf; 4] {
	let flat = blob_path::blob_root(data_dir).join(id.to_string());
	let sharded = blob_path::write_path(data_dir, id, "");
	let at = |in_shard: bool| if in_shard { &sharded } else { &flat };
	let (payload, owner) = (at(layout.0), at(layout.1));
	let files = [
		blob_path::sidecar_path(payload, ".type"),
		payload.clone(),
		blob_path::sidecar_path(payload, blob_path::OWNER_ID_SUFFIX),
		blob_path::sidecar_path(owner, ".owner"),
	];
	put(&files[0], b"text/plain");
	put(&files[1], b"payload");
	put(&files[2], format!("{holder}\n").as_bytes());
	put(&files[3], b"alice");
	files
}

#[test]
fn a_purge_cut_at_any_removal_is_finished_by_the_next() {
	for layout in LAYOUTS {
		for failing in 0..4 {
			let dir = tempfile::tempdir().expect("tempdir");
			let holder = AccountId::new();
			let account = BlobAccount::new_with_id("alice", Some(holder)).expect("name");
			let files = plant(dir.path(), Uuid::now_v7(), holder, layout);
			let mut calls = 0;
			let cut = shared_with(dir.path(), &account, |path| {
				calls += 1;
				if calls == failing + 1 {
					return Err(ErrorKind::PermissionDenied.into());
				}
				std::fs::remove_file(path)
			});
			assert!(cut.is_err(), "removal {failing}");

			shared(dir.path(), &account).expect("purge");

			for file in &files {
				assert!(!file.exists(), "removal {failing}: {}", file.display());
			}
		}
	}
}

#[tokio::test]
async fn a_recorded_blob_is_not_for_an_account_without_identifier() {
	for layout in LAYOUTS {
		let dir = tempfile::tempdir().expect("tempdir");
		let id = Uuid::now_v7();
		let files = plant(dir.path(), id, AccountId::new(), layout);
		let account = BlobAccount::new_with_id("alice", None).expect("name");
		let backend = FsBackend::new(dir.path().to_path_buf());

		let read = backend.get(&account, id, "").await.expect("get");
		let purged = shared(dir.path(), &account).expect("purge");

		assert_eq!(read, None, "{layout:?}");
		assert_eq!(purged, 0, "{layout:?}");
		assert!(files.iter().all(|file| file.exists()), "{layout:?}");

		std::fs::remove_file(&files[2]).expect("remove the record");
		let read = backend.get(&account, id, "").await.expect("get");
		let purged = shared(dir.path(), &account).expect("purge");

		assert_eq!(read.as_deref(), Some(b"payload".as_slice()), "{layout:?}");
		assert_eq!(purged, 1, "{layout:?}");
	}
}

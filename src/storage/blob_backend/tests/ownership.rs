//! Ownership of the blobs on disk: a shared blob that another holder of the
//! name recorded is neither read, removed nor purged; the pass that records
//! identifiers fills what is missing and nothing else; the identifier sidecar
//! goes with its blob and is never listed as a blob.

use super::*;
use crate::api::jmap::blob_path;
use crate::directory_store::AccountId;

fn runtime() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("build a current-thread runtime")
}

/// Plant a shared blob the way an older version wrote it: the payload and its
/// `.owner` sidecar at the sharded location.
fn plant_shared(
	data_dir: &std::path::Path,
	id: Uuid,
	owner: &str,
	bytes: &[u8],
) -> std::path::PathBuf {
	let payload = blob_path::write_path(data_dir, id, "");
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("dirs");
	std::fs::write(&payload, bytes).expect("payload");
	std::fs::write(blob_path::write_path(data_dir, id, ".owner"), owner).expect("owner");
	payload
}

fn owner_id_file(payload: &std::path::Path, id: Uuid) -> std::path::PathBuf {
	payload.with_file_name(format!("{id}.owner-id"))
}

fn holder(id: AccountId) -> BlobAccount {
	BlobAccount::new_with_id("alice", Some(id)).expect("alice")
}

#[test]
fn shared_blob_owner_id_is_filled_without_moving_payload() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"legacy");
	let alice = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	let written = rt
		.block_on(backend.fill_account_ids(&[("alice".to_string(), alice)]))
		.expect("fill");

	assert_eq!(written, 1);
	assert_eq!(std::fs::read(&payload).expect("payload"), b"legacy");
	assert_eq!(
		std::fs::read_to_string(owner_id_file(&payload, id)).expect("owner id"),
		format!("{alice}\n")
	);
	assert_eq!(
		std::fs::read_to_string(blob_path::write_path(dir.path(), id, ".owner")).expect("owner"),
		"alice"
	);
	let read = rt
		.block_on(backend.get(&holder(alice), id, ""))
		.expect("get");
	assert_eq!(read, Some(b"legacy".to_vec()));
}

#[test]
fn shared_blob_of_another_holder_survives_delete_and_purge() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"earlier");
	let earlier = AccountId::new();
	let later = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	rt.block_on(backend.fill_account_ids(&[("alice".to_string(), earlier)]))
		.expect("fill");
	let other = holder(later);

	assert_eq!(rt.block_on(backend.get(&other, id, "")).expect("get"), None);
	rt.block_on(backend.delete(&other, id, "")).expect("delete");
	assert!(
		payload.exists(),
		"the delete by another holder leaves the blob"
	);
	let purged = rt.block_on(backend.purge_account(&other)).expect("purge");
	assert_eq!(purged, 0);
	assert!(
		payload.exists(),
		"the purge by another holder leaves the blob"
	);
}

#[test]
fn shared_blob_is_read_by_its_holder_when_the_partition_is_foreign() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	plant_shared(dir.path(), id, "alice", b"shared");
	let earlier = AccountId::new();
	let later = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	// The partition records the earlier holder; the shared blob the later one.
	let partition = BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	rt.block_on(backend.put(&partition, Uuid::now_v7(), "", b"mine"))
		.expect("put");
	rt.block_on(backend.fill_account_ids(&[("alice".to_string(), later)]))
		.expect("fill");

	let read = rt
		.block_on(backend.get(&holder(later), id, ""))
		.expect("get");

	assert_eq!(read, Some(b"shared".to_vec()));
}

#[test]
fn invalid_partition_marker_refuses_blob_operations() {
	let dir = tempfile::tempdir().expect("tempdir");
	let alice = AccountId::new();
	let account = holder(alice);
	let partition = blob_path::account_dir(dir.path(), &account).expect("partition");
	std::fs::create_dir_all(&partition).expect("partition dir");
	std::fs::write(partition.join(blob_path::PARTITION_ID), "not-an-id").expect("marker");
	let id = Uuid::now_v7();
	let payload = blob_path::account_path(dir.path(), &account, id, "").expect("path");
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("dirs");
	std::fs::write(&payload, b"kept").expect("payload");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	assert!(rt.block_on(backend.get(&account, id, "")).is_err());
	assert!(rt.block_on(backend.delete(&account, id, "")).is_err());
	assert!(rt.block_on(backend.put(&account, id, "", b"new")).is_err());
	assert!(rt.block_on(backend.purge_account(&account)).is_err());
	assert_eq!(std::fs::read(&payload).expect("payload"), b"kept");
}

#[test]
fn a_marker_that_is_not_a_regular_file_is_an_error_and_a_missing_one_is_absent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let account = holder(AccountId::new());
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &account).expect("absent"),
		None
	);
	let partition = blob_path::account_dir(dir.path(), &account).expect("partition");
	std::fs::create_dir_all(partition.join(blob_path::PARTITION_ID)).expect("marker as dir");

	assert!(blob_path::checked_partition_id(dir.path(), &account).is_err());
}

#[test]
fn a_blob_without_identifier_is_readable_by_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	plant_shared(dir.path(), id, "alice", b"by name");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	let with_id = rt
		.block_on(backend.get(&holder(AccountId::new()), id, ""))
		.expect("get");
	let without = rt
		.block_on(backend.get(&BlobAccount::new("alice").expect("alice"), id, ""))
		.expect("get");

	assert_eq!(
		with_id,
		Some(b"by name".to_vec()),
		"no owner id: by name, as before"
	);
	assert_eq!(without, Some(b"by name".to_vec()));
}

#[test]
fn a_shared_blob_without_identifier_is_not_served_under_another_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"hers");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	for bob in [
		BlobAccount::new_with_id("bob", Some(AccountId::new())).expect("bob"),
		BlobAccount::new("bob").expect("bob"),
	] {
		for suffix in ["", ".owner"] {
			let read = rt.block_on(backend.get(&bob, id, suffix)).expect("get");
			assert_eq!(read, None, "another name reads {suffix:?}");
		}
		rt.block_on(backend.delete(&bob, id, "")).expect("delete");
	}

	assert!(payload.exists(), "another name removes nothing");
}

#[test]
fn a_shared_blob_with_no_recorded_owner_is_served_to_nobody() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = blob_path::write_path(dir.path(), id, "");
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("dirs");
	std::fs::write(&payload, b"unowned").expect("payload");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	let read = rt
		.block_on(backend.get(&holder(AccountId::new()), id, ""))
		.expect("get");

	assert_eq!(read, None);
}

#[test]
fn an_account_without_identifier_does_not_read_a_blob_recorded_for_another_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	plant_shared(dir.path(), id, "alice", b"hers");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	rt.block_on(backend.fill_account_ids(&[("alice".to_string(), AccountId::new())]))
		.expect("fill");

	let bob = BlobAccount::new("bob").expect("bob");
	let read = rt.block_on(backend.get(&bob, id, "")).expect("get");

	assert_eq!(read, None);
}

#[test]
fn the_identifier_sidecar_goes_with_the_blob_and_is_not_listed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"gone");
	let alice = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	rt.block_on(backend.fill_account_ids(&[("alice".to_string(), alice)]))
		.expect("fill");

	assert_eq!(rt.block_on(backend.list()).expect("list"), vec![id]);
	let purged = rt
		.block_on(backend.purge_account(&holder(alice)))
		.expect("purge");

	assert_eq!(purged, 1);
	assert!(!payload.exists());
	assert!(
		!owner_id_file(&payload, id).exists(),
		"the sidecar goes with the blob"
	);
	assert!(!blob_path::write_path(dir.path(), id, ".owner").exists());
}

#[test]
fn a_fill_run_twice_writes_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"once");
	let alice = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let accounts = [("alice".to_string(), alice)];

	let first = rt
		.block_on(backend.fill_account_ids(&accounts))
		.expect("first");
	let second = rt
		.block_on(backend.fill_account_ids(&accounts))
		.expect("second");

	assert_eq!(first, 1);
	assert_eq!(second, 0);
	assert_eq!(
		std::fs::read_to_string(owner_id_file(&payload, id)).expect("owner id"),
		format!("{alice}\n")
	);
}

#[test]
fn a_fill_never_overwrites_a_differing_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"kept");
	let first = AccountId::new();
	let second = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	rt.block_on(backend.fill_account_ids(&[("alice".to_string(), first)]))
		.expect("first");

	let again = rt
		.block_on(backend.fill_account_ids(&[("alice".to_string(), second)]))
		.expect("second");

	assert_eq!(again, 0);
	assert_eq!(
		std::fs::read_to_string(owner_id_file(&payload, id)).expect("owner id"),
		format!("{first}\n")
	);
}

#[test]
fn a_fill_claims_a_partition_that_has_no_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let id = Uuid::now_v7();
	rt.block_on(backend.put(&BlobAccount::new("alice").expect("alice"), id, "", b"p"))
		.expect("put");
	let alice = AccountId::new();
	let accounts = [("alice".to_string(), alice)];

	let first = rt
		.block_on(backend.fill_account_ids(&accounts))
		.expect("first");
	let second = rt
		.block_on(backend.fill_account_ids(&accounts))
		.expect("second");

	assert_eq!(first, 1);
	assert_eq!(second, 0);
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &holder(alice)).expect("marker"),
		Some(alice)
	);
}

#[test]
fn a_fill_of_an_empty_store_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	let written = rt
		.block_on(backend.fill_account_ids(&[("alice".to_string(), AccountId::new())]))
		.expect("fill");

	assert_eq!(written, 0);
}

#[test]
fn a_malformed_owner_id_is_skipped_by_the_fill_and_stops_the_reads() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"broken");
	std::fs::write(owner_id_file(&payload, id), "garbage").expect("planted");
	let alice = AccountId::new();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	let filled = rt.block_on(backend.fill_account_ids(&[("alice".to_string(), alice)]));
	let read = rt.block_on(backend.get(&holder(alice), id, ""));

	assert_eq!(filled.expect("the entry is skipped"), 0);
	assert!(read.is_err());
	assert_eq!(std::fs::read(&payload).expect("payload"), b"broken");
}

#[test]
fn an_entry_the_pass_cannot_record_does_not_stop_the_others() {
	let dir = tempfile::tempdir().expect("tempdir");
	let alice = AccountId::new();
	let bad = Uuid::now_v7();
	let payload = plant_shared(dir.path(), bad, "alice", b"broken");
	std::fs::write(owner_id_file(&payload, bad), "garbage").expect("planted");
	let good = Uuid::now_v7();
	let other = plant_shared(dir.path(), good, "alice", b"legacy");
	let backend = FsBackend::new(dir.path().to_path_buf());

	let filled = runtime()
		.block_on(backend.fill_account_ids(&[("alice".to_string(), alice)]))
		.expect("fill");

	assert_eq!(filled, 1);
	assert_eq!(
		std::fs::read_to_string(owner_id_file(&other, good)).expect("owner id"),
		format!("{alice}\n")
	);
}

#[test]
fn a_backend_that_does_not_record_identifiers_refuses_the_fill() {
	type Boxed<'a, T> =
		std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, BlobError>> + Send + 'a>>;
	struct Plain;
	impl BlobBackend for Plain {
		fn get(&self, _: &BlobAccount, _: Uuid, _: &str) -> Boxed<'_, Option<Vec<u8>>> {
			Box::pin(async { Ok(None) })
		}
		fn put(&self, _: &BlobAccount, _: Uuid, _: &str, _: &[u8]) -> Boxed<'_, ()> {
			Box::pin(async { Ok(()) })
		}
		fn delete(&self, _: &BlobAccount, _: Uuid, _: &str) -> Boxed<'_, ()> {
			Box::pin(async { Ok(()) })
		}
		fn list(&self) -> Boxed<'_, Vec<Uuid>> {
			Box::pin(async { Ok(Vec::new()) })
		}
	}
	let rt = runtime();

	let filled = rt.block_on(Plain.fill_account_ids(&[]));

	assert!(
		matches!(&filled, Err(BlobError::Io(error)) if error.kind() == std::io::ErrorKind::Unsupported),
		"an unsupported fill is an error, not a success: {filled:?}"
	);
}

#[test]
fn a_marker_or_owner_id_is_read_by_one_rule() {
	let id = AccountId::new();
	let text = format!("{id}\n");

	assert_eq!(
		crate::storage::blob_backend::parse_marker(text.as_bytes()),
		Ok(id)
	);
	assert!(
		crate::storage::blob_backend::parse_marker(b"not-an-id").is_err(),
		"not an identifier"
	);
	assert!(
		crate::storage::blob_backend::parse_marker(&[0xff, 0xfe]).is_err(),
		"not text"
	);
	assert!(
		crate::storage::blob_backend::parse_marker(&[b'a'; 200]).is_err(),
		"longer than a marker"
	);
}

#[test]
fn the_trait_call_reaches_the_configured_backend() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"via trait");
	let backend = build(dir.path(), None).expect("build");
	let alice = AccountId::new();
	let rt = runtime();

	let written = rt
		.block_on(backend.fill_account_ids(&[("alice".to_string(), alice)]))
		.expect("fill");

	assert_eq!(written, 1);
	assert!(owner_id_file(&payload, id).exists());
}

/// A flat payload whose `.owner` the backfill wrote at the sharded location is
/// given its holder, kept from a later one and purged by its own.
#[test]
fn a_flat_blob_with_a_sharded_owner_is_filled_and_purged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = blob_path::blob_root(dir.path()).join(id.to_string());
	let owner = blob_path::write_path(dir.path(), id, ".owner");
	std::fs::create_dir_all(owner.parent().expect("parent")).expect("dirs");
	std::fs::write(&payload, b"flat").expect("payload");
	std::fs::write(&owner, "alice").expect("owner");
	let alice = AccountId::new();
	let later = holder(AccountId::new());
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();

	let written = rt
		.block_on(backend.fill_account_ids(&[("alice".to_string(), alice)]))
		.expect("fill");

	assert_eq!(written, 1);
	for suffix in ["", ".owner"] {
		let read = rt.block_on(backend.get(&later, id, suffix)).expect("get");
		assert_eq!(read, None, "another holder reads {suffix:?}");
		rt.block_on(backend.delete(&later, id, suffix))
			.expect("delete");
	}
	assert!(payload.exists() && owner.exists());
	let purged = rt
		.block_on(backend.purge_account(&holder(alice)))
		.expect("purge");
	assert_eq!(purged, 1);
	assert!(!payload.exists() && !owner.exists());
}

#[test]
fn a_record_longer_than_it_is_compared_is_not_read_whole() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let account = holder(AccountId::new());
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let long = vec![b'a'; 64 * 1024];
	for suffix in [".owner", ".owner-id"] {
		rt.block_on(backend.put(&account, id, suffix, &long))
			.expect("put");
	}
	let payload = plant_shared(dir.path(), Uuid::now_v7(), "alice", b"shared");
	std::fs::write(blob_path::sidecar_path(&payload, ".owner"), &long).expect("owner");

	for (suffix, cap) in [(".owner", 1024), (".owner-id", 128)] {
		let read = rt.block_on(backend.get(&account, id, suffix)).expect("get");
		assert_eq!(read.map(|bytes| bytes.len()), Some(cap + 1), "{suffix}");
	}
	let shared = payload
		.file_name()
		.and_then(|name| name.to_str())
		.and_then(|name| Uuid::parse_str(name).ok())
		.expect("id");
	let owner = blob_path::shared_owner(dir.path(), &payload, shared).expect("owner");
	assert_eq!(owner.map(|(_, bytes)| bytes.len()), Some(1025));
}

/// The fill writes a record and finds the payload purged under it: the record
/// does not stay.
#[test]
fn a_record_filled_beside_a_purge_is_taken_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	let payload = plant_shared(dir.path(), id, "alice", b"shared");
	std::fs::remove_file(&payload).expect("the purge takes the payload");

	let stays = super::super::fs_backend::fill::record_holder(&payload, id, AccountId::new())
		.expect("record");

	assert!(!stays);
	assert!(!owner_id_file(&payload, id).exists());
}

#[test]
fn a_marker_of_the_cap_is_read_and_one_byte_longer_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(blob_path::PARTITION_ID);
	let id = AccountId::new();
	for (len, accepted) in [(128, true), (129, false)] {
		let mut record = id.to_string().into_bytes();
		record.resize(len, b'\n');
		std::fs::write(&path, &record).expect("marker");

		let parsed = crate::storage::blob_backend::parse_marker(&record);
		let read = blob_path::read_id_file(&path);

		assert_eq!(parsed.ok(), accepted.then_some(id), "{len}");
		assert_eq!(read.ok().flatten(), accepted.then_some(id), "{len}");
	}
}

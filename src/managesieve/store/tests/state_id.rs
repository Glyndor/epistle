//! The opaque state of the scripts: a UUID v7 minted by every change, never
//! a number an index that was rebuilt could count up to again.

use super::*;

fn store(dir: &std::path::Path) -> ScriptStore {
	ScriptStore::new(dir, "alice")
}

fn index_path(dir: &std::path::Path) -> std::path::PathBuf {
	dir.join("alice/sieve/.index.json")
}

#[test]
fn a_store_that_has_never_changed_has_the_nil_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	assert_eq!(s.state_id().expect("state"), uuid::Uuid::nil());
	assert_eq!(s.state_id().expect("state"), uuid::Uuid::nil());
	assert_eq!(s.snapshot().expect("snapshot").0, uuid::Uuid::nil());
}

#[test]
fn every_change_mints_a_new_v7_state_and_reading_keeps_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("a", "keep;\r\n").expect("put");
	let first = s.state_id().expect("state");
	assert_eq!(first.get_version_num(), 7);
	for _ in 0..3 {
		assert_eq!(s.state_id().expect("state"), first);
		assert_eq!(s.snapshot().expect("snapshot").0, first);
	}
	// A store opened again, as after a restart, reads the same state.
	assert_eq!(store(dir.path()).state_id().expect("state"), first);
	s.put("a", "discard;\r\n").expect("rewrite");
	let second = s.state_id().expect("state");
	assert_eq!(second.get_version_num(), 7);
	assert_ne!(second, first);
	s.set_active(Some("a")).expect("activate");
	assert_ne!(s.state_id().expect("state"), second);
}

#[test]
fn a_rebuilt_index_counts_to_the_same_number_under_another_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("a", "keep;\r\n").expect("put");
	let (counter, state) = (s.state().expect("counter"), s.state_id().expect("state"));
	// The index is lost and rebuilt from the one script on disk: the tally
	// is one again, as it was, and the state is not.
	std::fs::remove_file(index_path(dir.path())).expect("remove");
	let (rebuilt_state, scripts) = s.snapshot().expect("snapshot");
	assert_eq!(scripts.len(), 1);
	assert_eq!(s.state().expect("counter"), counter);
	assert_ne!(rebuilt_state, state);
	assert_eq!(rebuilt_state.get_version_num(), 7);
	assert_eq!(s.state_id().expect("state"), rebuilt_state);
}

#[test]
fn an_index_from_before_states_is_given_one_once_and_keeps_its_ids() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	let made = s.create("a", "keep;\r\n").expect("create");
	let counter = s.state().expect("counter");
	let path = index_path(dir.path());
	let mut index: serde_json::Value =
		serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
	index.as_object_mut().expect("object").remove("state_id");
	std::fs::write(&path, serde_json::to_vec(&index).expect("json")).expect("write");
	let first = s.state_id().expect("state");
	assert_eq!(first.get_version_num(), 7);
	assert_eq!(s.state_id().expect("state"), first);
	assert_eq!(s.state().expect("counter"), counter + 1);
	assert_eq!(s.list().expect("list")[0].id, made.id);
}

#[test]
fn a_run_reports_the_state_it_will_leave() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("a", "keep;\r\n").expect("put");
	let before = s.state_id().expect("state");
	let (old, new) = s
		.transact(Some(before), |tx| {
			let old = tx.state_id();
			tx.create("b", "keep;\r\n").expect("create");
			(old, tx.state_id())
		})
		.expect("transact");
	assert_eq!(old, before);
	assert_ne!(new, before);
	assert_eq!(s.state_id().expect("state"), new, "what was told is stored");
	// A run that changes nothing leaves the state alone.
	let (old, new) = s
		.transact(Some(new), |tx| (tx.state_id(), tx.state_id()))
		.expect("transact");
	assert_eq!(old, new);
	assert_eq!(s.state_id().expect("state"), new);
}

#[test]
fn a_state_from_before_a_rebuild_is_a_mismatch() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("a", "keep;\r\n").expect("put");
	let old = s.state_id().expect("state");
	std::fs::remove_file(index_path(dir.path())).expect("remove");
	let outcome = s.transact(Some(old), |tx| tx.create("b", "keep;\r\n").map(|_| ()));
	assert_eq!(outcome.map(|_| ()), Err(StoreError::StateMismatch));
	assert!(s.get("b").is_err());
}

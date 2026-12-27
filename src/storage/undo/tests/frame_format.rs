//! A frame an earlier release wrote has no `served` and no `attempts`: it
//! reads with nothing served and no failure, and every other field intact.

use super::harness::*;
use crate::storage::undo::Held;

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

#[test]
fn a_frame_without_served_and_attempts_reads_with_neither() {
	let rig = rig(ON);
	let (id, _) = submit(&rig, "alice", &["bob@example.org", "carol@remote.example"]);
	let due = rig.store.due(u64::MAX).expect("due");
	let mut held = rig.store.claim(&due[0]).expect("claim").expect("held");
	held.served = vec!["bob@example.org".to_string()];
	held.attempts = 2;
	let bytes = held.to_bytes().expect("frame");

	// The frame as the earlier release wrote it: the two keys are absent.
	let length = u32::from_be_bytes(bytes[..4].try_into().expect("length")) as usize;
	let mut meta: serde_json::Value =
		serde_json::from_slice(&bytes[4..4 + length]).expect("metadata");
	let fields = meta.as_object_mut().expect("object");
	fields.remove("served");
	fields.remove("attempts");
	let meta = serde_json::to_vec(&meta).expect("metadata");
	let mut old = u32::try_from(meta.len())
		.expect("length")
		.to_be_bytes()
		.to_vec();
	old.extend_from_slice(&meta);
	old.extend_from_slice(&bytes[4 + length..]);

	let read = Held::from_bytes(&old).expect("an earlier frame reads");
	assert_eq!(read.id, id);
	assert_eq!(read.account, "alice");
	assert_eq!(read.release_at, held.release_at);
	assert_eq!(read.message.recipients, held.message.recipients);
	assert_eq!(read.message.data, held.message.data);
	assert!(read.served.is_empty(), "{:?}", read.served);
	assert_eq!(read.attempts, 0);
}

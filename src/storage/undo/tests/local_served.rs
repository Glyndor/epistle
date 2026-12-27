//! A local recipient served by a hand-on that then fails for another one is
//! not served again by the retry, however its address is spelled.

use std::sync::Arc;

use super::harness::*;
use crate::directory_store::DirectoryHandle;
use crate::smtp::sink::{MessageSink, Submission};
use crate::storage::undo::{Releaser, UndoPolicy, UndoSink, UndoStore};
use crate::storage::{MessageCrypto, SplitDelivery};

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

fn directory_with_dave() -> DirectoryHandle {
	DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			("bob@example.org".to_string(), "bob".to_string()),
			("dave@example.org".to_string(), "dave".to_string()),
		],
	))
}

/// The account `dave` cannot be written: its folder is a file.
fn block(root: &std::path::Path) -> std::path::PathBuf {
	let accounts = root.join("accounts");
	std::fs::create_dir_all(&accounts).expect("accounts");
	let blocked = accounts.join("dave");
	std::fs::write(&blocked, b"").expect("block dave");
	blocked
}

#[test]
fn a_local_recipient_served_before_a_failure_is_not_served_again() {
	for bob in ["bob@example.org", "Bob@Example.org"] {
		let dir = tempfile::tempdir().expect("tempdir");
		let routing: Arc<dyn MessageSink> =
			Arc::new(SplitDelivery::new(dir.path(), directory_with_dave()).expect("routing"));
		let store =
			Arc::new(UndoStore::open(dir.path(), MessageCrypto::disabled()).expect("store"));
		let sink = UndoSink::new(
			Arc::clone(&routing),
			Arc::clone(&store),
			UndoPolicy::from_config(&config(ON)),
			directory_with_dave(),
		);
		let releaser = Releaser::new(Arc::clone(&store), routing, style());
		let id = uuid::Uuid::now_v7();
		sink.submit(
			message(&[bob, "dave@example.org"]),
			id,
			"alice",
			&Submission::default(),
		)
		.expect("submit");
		let release_at = store.lookup(id).expect("lookup").expect("held").1;
		let blocked = block(dir.path());

		let first = releaser.release_due(release_at).expect("first pass");
		assert_eq!(first.waiting, 1, "{bob}: dave cannot be written yet");
		assert_eq!(inbox_count(dir.path(), "bob"), 1, "{bob}: bob is served");

		std::fs::remove_file(&blocked).expect("unblock dave");
		let second = releaser.release_due(release_at + 2).expect("second pass");
		assert_eq!(second.released, 1, "{bob}");
		assert_eq!(inbox_count(dir.path(), "bob"), 1, "{bob}: no second copy");
		assert_eq!(inbox_count(dir.path(), "dave"), 1, "{bob}");
	}
}

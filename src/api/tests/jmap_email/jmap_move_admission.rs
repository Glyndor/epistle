//! `Email/set` that moves a message to another mailbox: the copy it appends is
//! admitted under the account's admission lock, is never refused for the quota
//! (a move adds nothing to the usage), and it is taken back when the source
//! cannot be removed, so that a retry does not make a second copy.

#[cfg(unix)]
use std::path::PathBuf;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::base::{TOKEN, request_with_body, test_state};
use super::router;
use crate::imap::mailbox::Snapshot;
use crate::storage::MessageCrypto;

const RAW: &[u8] = b"From: a@example.org\r\nSubject: moved\r\n\r\nbody\r\n";

/// The number of messages in `mailbox` of alice, zero when it does not exist.
fn messages_in(dir: &std::path::Path, mailbox: &str) -> usize {
	Snapshot::open(dir, "alice", mailbox, &MessageCrypto::disabled())
		.map_or(0, |snapshot| snapshot.messages().count())
}

/// Move `id` of alice to `Work` with one `Email/set`; the answer's method arguments.
async fn move_to_work(app: &axum::Router, id: &str) -> Value {
	let req = json!({"methodCalls": [["Email/set", {
		"accountId": "alice",
		"update": { (id): { "mailboxIds": { "Work": true } } },
	}, "d1"]]});
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0][1].clone()
}

#[tokio::test]
async fn a_move_within_the_quota_leaves_the_message_in_its_new_mailbox_only() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = crate::imap::mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		RAW,
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string();
	let app = router(test_state(dir.path(), 0).with_quota(1_000_000));

	let answer = move_to_work(&app, &id).await;

	assert_eq!(answer["updated"][&id], Value::Null, "{answer}");
	assert_eq!(messages_in(dir.path(), "INBOX"), 0);
	assert_eq!(messages_in(dir.path(), "Work"), 1);
}

#[tokio::test]
async fn a_move_over_the_quota_is_not_refused_since_it_adds_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = crate::imap::mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		RAW,
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string();
	// A limit of one byte: the account is over it already, and a move adds
	// nothing to its usage, so the move is not refused.
	let app = router(test_state(dir.path(), 0).with_quota(1));

	let answer = move_to_work(&app, &id).await;

	assert_eq!(answer["updated"][&id], Value::Null, "{answer}");
	assert_eq!(messages_in(dir.path(), "INBOX"), 0, "the source is removed");
	assert_eq!(messages_in(dir.path(), "Work"), 1, "the message is in Work");
}

#[cfg(unix)]
fn holds_a_message(folder: &std::path::Path) -> bool {
	std::fs::read_dir(folder).is_ok_and(|entries| {
		entries
			.flatten()
			.any(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
	})
}

/// Make `inbox` read-only at the first file operation made after a message
/// appears in `work`: the source has been opened and the copy appended, so
/// what is refused from there on is the removal of the source.
#[cfg(unix)]
fn read_only_once_copied(work: PathBuf, inbox: PathBuf) {
	use std::os::unix::fs::PermissionsExt;

	crate::util::fs_walk::rooted::hook::set(move || {
		if !holds_a_message(&work) {
			return read_only_once_copied(work.clone(), inbox.clone());
		}
		std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o500))
			.expect("read only");
	});
}

#[cfg(unix)]
#[tokio::test]
async fn a_move_whose_source_cannot_be_removed_takes_its_copy_back() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().expect("tempdir");
	let id = crate::imap::mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		RAW,
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string();
	let inbox = dir.path().join("accounts/alice/new");
	let app = router(test_state(dir.path(), 0));
	read_only_once_copied(
		dir.path().join("accounts/alice/folders/Work/new"),
		inbox.clone(),
	);

	let answer = move_to_work(&app, &id).await;

	assert!(
		std::fs::File::create(inbox.join("probe")).is_err(),
		"the folder of the source was not made read-only, or this test runs as root"
	);
	std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o700)).expect("writable");
	assert_eq!(answer["notUpdated"][&id]["type"], "serverFail", "{answer}");
	assert_eq!(messages_in(dir.path(), "INBOX"), 1, "the source stays");
	assert_eq!(messages_in(dir.path(), "Work"), 0, "the copy is taken back");
}

#[cfg(unix)]
#[tokio::test]
async fn a_move_of_a_message_whose_mailbox_cannot_be_opened_is_a_server_failure() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().expect("tempdir");
	let id = crate::imap::mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		RAW,
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string();
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o500)).expect("read only");
	assert!(
		std::fs::File::create(inbox.join("probe")).is_err(),
		"this test needs a folder that cannot be changed, so it must not run as root"
	);
	let app = router(test_state(dir.path(), 0));

	let answer = move_to_work(&app, &id).await;
	// An id no mailbox holds is still unknown, whatever cannot be opened.
	let unknown = uuid::Uuid::now_v7().to_string();
	let missing = move_to_work(&app, &unknown).await;

	std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o700)).expect("writable");
	assert_eq!(answer["notUpdated"][&id]["type"], "serverFail", "{answer}");
	assert_eq!(
		missing["notUpdated"][&unknown]["type"], "notFound",
		"{missing}"
	);
	assert_eq!(messages_in(dir.path(), "INBOX"), 1, "the source stays");
	assert_eq!(messages_in(dir.path(), "Work"), 0, "nothing was copied");
}

/// The removal of the source fails once the source is no longer there: the
/// copy is all there is, and it is not taken back.
#[cfg(unix)]
#[tokio::test]
async fn a_removal_that_fails_after_the_source_is_gone_keeps_the_copy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("tempdir");
	let id = crate::imap::mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		RAW,
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string();
	let app = router(test_state(dir.path(), 0));
	// Once the copy is in place the folder of the source becomes a link out of
	// the store: the message is not in it, and the removal is refused.
	let inbox = dir.path().join("accounts/alice/new");
	lose_source_once_copied(
		dir.path().join("accounts/alice/folders/Work/new"),
		(inbox, outside.path().to_path_buf()),
	);

	let answer = move_to_work(&app, &id).await;

	assert_eq!(answer["notUpdated"][&id]["type"], "serverFail", "{answer}");
	assert_eq!(messages_in(dir.path(), "Work"), 1, "the only copy is kept");
}

#[cfg(unix)]
fn lose_source_once_copied(work: PathBuf, (inbox, outside): (PathBuf, PathBuf)) {
	crate::util::fs_walk::rooted::hook::set(move || {
		if !holds_a_message(&work) {
			return lose_source_once_copied(work.clone(), (inbox.clone(), outside.clone()));
		}
		std::fs::remove_dir_all(&inbox).expect("source gone");
		std::os::unix::fs::symlink(&outside, &inbox).expect("link");
	});
}

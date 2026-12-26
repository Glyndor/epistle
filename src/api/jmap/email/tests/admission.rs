//! `Email/set` create and `Email/copy` waiting for the admission lock of their
//! account leave the runtime worker to other tasks.

use serde_json::json;

use super::super::copy::copy_email;
use super::super::create_email;
use crate::api::jmap::Uploads;
use crate::api::jmap::email_build::Sources;
use crate::imap::mailbox;
use crate::imap::threads::Wait;
use crate::storage::MessageCrypto;
use crate::test_support::admission::hold_admission;

fn account() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("mkdir");
	dir
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_create_waiting_for_admission_leaves_the_worker() {
	let dir = account();
	let holder = hold_admission(dir.path(), "alice");
	let path = dir.path().to_path_buf();
	tokio::spawn(async move {
		let (crypto, uploads) = (MessageCrypto::disabled(), Uploads::default());
		let sources = Sources {
			data_dir: &path,
			account: "alice",
			crypto: &crypto,
			uploads: &uploads,
			limit: 1 << 20,
			spent: std::cell::Cell::new(0),
		};
		let spec = json!({"mailboxIds": {"INBOX": true}, "subject": "One"});
		create_email(&spec, &sources, 1 << 20, None, &Wait::default()).expect("created");
	})
	.await
	.expect("task");
	assert!(holder.a_task_ran());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_copy_waiting_for_admission_leaves_the_worker() {
	let dir = account();
	let crypto = MessageCrypto::disabled();
	let raw = b"Subject: One\r\n\r\nbody\r\n";
	let id = mailbox::append(dir.path(), "alice", "INBOX", &[], raw, &crypto).expect("append");
	let holder = hold_admission(dir.path(), "alice");
	let path = dir.path().to_path_buf();
	tokio::spawn(async move {
		let spec = json!({"id": id.to_string(), "mailboxIds": {"INBOX": true}});
		let wait = Wait::default();
		copy_email(&path, "alice", "alice", &spec, &crypto, None, &wait).expect("copied");
	})
	.await
	.expect("task");
	assert!(holder.a_task_ran());
}

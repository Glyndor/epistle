//! The delivery record of a cancelled recipient carries the identifier the
//! entry was queued under.

use std::collections::BTreeMap;

use crate::directory_store::AccountId;
use crate::smtp::session::AcceptedMessage;
use crate::storage::{FsSpool, StoreOptions};

#[test]
fn a_cancel_records_the_identifier_of_the_entry_and_not_the_one_the_name_holds_now() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("spool");
	let queued_as = AccountId::new();
	crate::log_id::set_for_tests("cancel-id-alice", AccountId::new());
	let id = uuid::Uuid::now_v7();
	spool
		.store_stamped(
			&AcceptedMessage {
				reverse_path: "alice@sender.example".into(),
				recipients: vec!["bob@remote.example".into()],
				data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			id,
			&StoreOptions {
				account: Some("cancel-id-alice"),
				extra: &BTreeMap::new(),
				owner: None,
				class: crate::evidence::MailClass::Personal,
				evidence: None,
				retain_days: 0,
			},
			Some(queued_as),
		)
		.expect("store");
	crate::queue::cancel::remove_if(
		&spool,
		&crate::evidence::service::root_of(dir.path()),
		(dir.path(), 30),
		id,
		1_700_000_000,
		None,
		|_| Ok(()),
	)
	.expect("cancel");

	let root = dir.path().join("deliverylog");
	let mut lines = Vec::new();
	for entry in std::fs::read_dir(&root).expect("log") {
		let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read");
		lines.extend(text.lines().map(str::to_string));
	}
	assert_eq!(lines.len(), 1, "{lines:?}");
	let line: serde_json::Value = serde_json::from_str(&lines[0]).expect("json");
	assert_eq!(line["outcome"], "canceled");
	assert_eq!(line["account_id"], queued_as.to_string());
}

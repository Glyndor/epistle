//! Rules that refuse several recipients for different reasons: one failure
//! report per reason, each naming only its own recipients; and a null sender
//! is never answered.

use super::base::{directory, folder_count, inbox_count, message, spool_count};
use super::*;
use std::fs;

fn write_filter(root: &std::path::Path, account: &str, script: &str) {
	let account_dir = root.join("accounts").join(account);
	fs::create_dir_all(&account_dir).expect("mkdir");
	fs::write(account_dir.join("filter.sieve"), script).expect("filter");
}

#[test]
fn two_reasons_make_two_reports_each_naming_its_own_recipients() {
	let dir = tempfile::tempdir().expect("tempdir");
	let directory =
		crate::directory_store::DirectoryHandle::new(crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[
				("alice@example.org".to_string(), "alice".to_string()),
				("bob@example.org".to_string(), "bob".to_string()),
			],
		));
	write_filter(dir.path(), "alice", "reject \"R1\";");
	write_filter(dir.path(), "bob", "reject \"R2\";");
	let sink = SplitDelivery::new(dir.path(), directory).expect("sink");
	let mut msg = message(&["alice@example.org", "bob@example.org"]);
	msg.reverse_path = "sender@elsewhere.example".into();
	msg.sender_verified = true;

	sink.deliver(msg).expect("deliver");

	assert_eq!(inbox_count(dir.path(), "alice"), 0);
	assert_eq!(inbox_count(dir.path(), "bob"), 0);
	let spool = FsSpool::open(dir.path()).expect("spool");
	let mut reports: Vec<(Vec<String>, String)> = spool
		.list()
		.expect("list")
		.into_iter()
		.map(|id| {
			let entry = spool.load(id).expect("load");
			(
				entry.envelope.recipients,
				String::from_utf8_lossy(&entry.data).to_string(),
			)
		})
		.collect();
	reports.sort();
	// Each report goes back to the sender and names only the recipient its rule refused.
	assert_eq!(reports.len(), 2, "{reports:?}");
	let names = |who: &str| {
		reports
			.iter()
			.filter(|(recipients, body)| {
				recipients == &["sender@elsewhere.example".to_string()]
					&& body.contains(who)
					&& !body.contains(if who.starts_with("alice") {
						"bob@example.org"
					} else {
						"alice@example.org"
					})
			})
			.count()
	};
	assert_eq!(names("alice@example.org"), 1, "{reports:?}");
	assert_eq!(names("bob@example.org"), 1, "{reports:?}");
}

#[test]
fn a_null_sender_refused_by_a_rule_gets_no_report_and_no_copy() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_filter(dir.path(), "alice", "reject \"no\";");
	let sink = SplitDelivery::new(dir.path(), directory()).expect("sink");
	let mut msg = message(&["alice@example.org"]);
	msg.reverse_path = String::new();
	msg.sender_verified = true;

	sink.deliver(msg).expect("deliver");

	assert_eq!(spool_count(dir.path()), 0, "no report is queued");
	assert_eq!(inbox_count(dir.path(), "alice"), 0);
	assert_eq!(folder_count(dir.path(), "alice", "Junk"), 0);
}

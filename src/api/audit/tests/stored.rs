//! What the stored line of each emitter holds.

use std::net::IpAddr;
use std::path::Path;

use serde_json::{Value, json};

use super::*;
use crate::directory_store::{AccountId, Removed};
use crate::storage::audit_log::{AuditLog, scoped};

/// The lines `write` stores in a log of its own.
fn stored(write: impl FnOnce()) -> Vec<Value> {
	let dir = tempfile::tempdir().expect("tempdir");
	{
		let _log = scoped(Some(AuditLog::new(dir.path())));
		write();
	}
	lines(dir.path())
}

fn lines(data_dir: &Path) -> Vec<Value> {
	let written: String = std::fs::read_dir(data_dir.join("audit"))
		.expect("audit folder")
		.map(|file| std::fs::read_to_string(file.expect("entry").path()).expect("read"))
		.collect();
	written
		.lines()
		.map(|line| serde_json::from_str(line).expect("a line of JSON"))
		.collect()
}

fn owned(addresses: &[&str]) -> Vec<String> {
	addresses
		.iter()
		.map(|address| (*address).to_string())
		.collect()
}

#[test]
fn a_privilege_change_is_stored_with_the_account_and_the_client() {
	let client: IpAddr = "198.51.100.7".parse().expect("an address");
	let lines = stored(|| {
		log_privilege_change(AuditEvent::PublicKeyAdded, "stored-key", None);
		log_privilege_change(AuditEvent::PublicKeyAdded, "stored-key", Some(client));
	});
	assert_eq!(lines.len(), 2, "{lines:?}");
	// Derived after the writes: another test of the process may install the key.
	let account = crate::log_id::account("stored-key");
	for (line, client) in lines.iter().zip(["unknown", "198.51.100.7"]) {
		assert_eq!(line["event"], "public_key.added", "{line}");
		assert_eq!(line["account"], account.as_str(), "{line}");
		assert_eq!(line["client_ip"], client, "{line}");
	}
}

#[test]
fn a_limited_submission_is_stored_with_its_numbers() {
	let lines = stored(|| log_send_limited("stored-limit", None, 7, 10));
	assert_eq!(lines.len(), 1, "{lines:?}");
	let line = &lines[0];
	assert_eq!(line["event"], "send.new_recipients_limited", "{line}");
	assert_eq!(
		line["account"],
		crate::log_id::account("stored-limit"),
		"{line}"
	);
	assert_eq!(line["client_ip"], "unknown", "{line}");
	assert_eq!(line["count"], json!(7), "{line}");
	assert_eq!(line["limit"], json!(10), "{line}");
}

#[test]
fn the_domains_of_a_removed_account_are_stored_lowercased_and_sorted() {
	let addresses = owned(&["c@other.example.org", "a@Example.ORG", "b@example.org"]);
	let lines = stored(|| {
		log_account_removal("stored-removed", None, &Removed::default(), &addresses);
	});
	assert_eq!(lines.len(), 1, "{lines:?}");
	let line = &lines[0];
	assert_eq!(
		line["domain"],
		json!(["example.org", "other.example.org"]),
		"{line}"
	);
	assert!(!line.to_string().contains('@'), "{line}");
}

#[test]
fn an_unfinished_removal_of_one_domain_stores_it_as_a_string() {
	let addresses = owned(&["a@example.org"]);
	let lines = stored(|| {
		log_account_removal_incomplete("stored-incomplete", None, &addresses);
	});
	assert_eq!(lines.len(), 1, "{lines:?}");
	let line = &lines[0];
	assert_eq!(line["event"], "account.removal_incomplete", "{line}");
	let account = crate::log_id::account("stored-incomplete");
	assert_eq!(line["account"], account.as_str(), "{line}");
	assert_eq!(line["client_ip"], "unknown", "{line}");
	assert_eq!(line["domain"], "example.org", "{line}");
	assert!(!line.to_string().contains('@'), "{line}");
}

#[test]
fn a_removal_by_a_command_names_the_account_by_its_identifier_or_by_its_name() {
	let id = AccountId::new();
	let addresses = owned(&["a@example.org"]);
	let lines = stored(|| {
		for held in [None, Some(id)] {
			log_account_removal_by_command("stored-command", held, &Removed::default(), &addresses);
		}
	});
	assert_eq!(lines.len(), 2, "{lines:?}");
	let by_name = crate::log_id::legacy("stored-command");
	let by_id = crate::log_id::of(&id);
	assert_eq!((by_name.len(), by_id.len()), (17, 37));
	for (line, account) in lines.iter().zip([by_name, by_id]) {
		assert_eq!(line["account"], account.as_str(), "{line}");
		assert_eq!(line["domain"], "example.org", "{line}");
	}
}

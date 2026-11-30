//! `epistle suppression list` says when and why an address was suppressed.

use super::*;
use crate::queue::tests::test_remote::{FakeRemote, Script};
use crate::smtp::session::AcceptedMessage;
use std::collections::BTreeMap;

fn config(data_dir: &std::path::Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	toml::from_str(&toml).expect("config parses")
}

/// Send one message from alice@example.org to carol@remote.example, whose
/// exchanger answers `reply` to RCPT TO.
async fn refused_with(data_dir: &std::path::Path, reply: &str) {
	let spool = crate::storage::FsSpool::open(data_dir).expect("spool");
	spool
		.store(
			&AcceptedMessage {
				reverse_path: "alice@example.org".into(),
				recipients: vec!["carol@remote.example".to_string()],
				data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			None,
			&BTreeMap::new(),
		)
		.expect("store");
	let remote = FakeRemote::default();
	remote.script(
		"remote.example",
		Script::rcpt("carol@remote.example", reply),
	);
	let worker = crate::queue::Worker::new(spool, std::sync::Arc::new(remote), "mail.example.org")
		.with_suppression(SuppressionList::open(data_dir).expect("open"));
	worker.pass().await.expect("pass");
}

#[tokio::test]
async fn the_list_gives_the_date_and_the_reply_of_a_hard_bounce() {
	let dir = tempfile::tempdir().expect("tempdir");
	refused_with(dir.path(), "550 5.1.1 no such user").await;

	let mut out = Vec::new();
	assert_eq!(
		list(
			&config(dir.path()),
			Some("alice@example.org"),
			false,
			&mut out
		),
		ExitCode::SUCCESS
	);
	let out = String::from_utf8(out).expect("utf8");
	let fields: Vec<&str> = out.trim_end().split('\t').collect();
	assert_eq!(
		fields.len(),
		3,
		"address, date and reason, tab separated: {out:?}"
	);
	assert_eq!(fields[0], "carol@remote.example");
	assert!(
		fields[1].len() == 20 && fields[1].ends_with('Z'),
		"RFC 3339 date: {:?}",
		fields[1]
	);
	assert_eq!(fields[2], "550 5.1.1 no such user");

	let mut out = Vec::new();
	let _ = list(
		&config(dir.path()),
		Some("alice@example.org"),
		true,
		&mut out,
	);
	let value: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(value[0]["address"], "carol@remote.example");
	assert_eq!(value[0]["account"], "alice@example.org");
	assert_eq!(value[0]["reason"], "550 5.1.1 no such user");
	assert_eq!(value[0]["since"], fields[1]);
}

#[test]
fn an_address_without_a_recorded_reason_lists_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	// A marker written before reasons were recorded holds the address only.
	SuppressionList::open(dir.path())
		.expect("open")
		.suppress("bob@example.net");

	let mut out = Vec::new();
	let _ = list(&config(dir.path()), None, false, &mut out);
	assert_eq!(String::from_utf8(out).expect("utf8"), "bob@example.net\n");
}

#[test]
fn an_address_added_by_hand_says_so() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = config(dir.path());
	let _ = add(
		&config,
		"bob@example.net",
		None,
		None,
		false,
		&mut Vec::new(),
	);

	let mut out = Vec::new();
	let _ = list(&config, None, false, &mut out);
	let out = String::from_utf8(out).expect("utf8");
	let fields: Vec<&str> = out.trim_end().split('\t').collect();
	assert_eq!(fields.len(), 3, "{out:?}");
	assert_eq!(fields[2], "added by hand (epistle suppression add)");
}

#[test]
fn a_tenants_list_is_listed_and_cleared_from_the_cli() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let text = format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['a.example']\n[[tenant]]\nname = 'acme'\ndomains = ['a.example']\n",
		dir.path()
	);
	let rules = crate::queue::SuppressionRules::from_config(
		&crate::config::Config::parse_text(&text, std::path::Path::new("mail.toml"))
			.expect("config"),
	);
	list.publish_tenants(&rules).expect("publish");
	list.record_bounce(&rules, "alice@a.example", "gone@example.net", "550", 1)
		.expect("record");
	let config = config(dir.path());
	let mut out = Vec::new();
	let list_it = TenantCli::List {
		tenant: "acme".into(),
		json: false,
	};
	assert_eq!(tenant(&config, list_it, &mut out), ExitCode::SUCCESS);
	assert_eq!(
		String::from_utf8(out).expect("utf8"),
		"gone@example.net\t1970-01-01T00:00:01Z\t550\tuntil 1970-04-01T00:00:01Z\n"
	);
	let mut out = Vec::new();
	let remove = TenantCli::Remove {
		tenant: "acme".into(),
		address: "gone@example.net".into(),
		json: false,
	};
	assert_eq!(tenant(&config, remove, &mut out), ExitCode::SUCCESS);
	assert!(list.list_for_tenant("acme").is_empty());
}

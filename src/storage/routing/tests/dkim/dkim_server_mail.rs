//! Mail the server writes from its own host name (DMARC and TLS-RPT reports) is
//! signed for the hosted domain above the host name, where the key is
//! published, and so passes DKIM and aligns with its From. The failure reports
//! a delivery writes are signed for the hosted domain of their From the same way.

use super::super::*;
use std::collections::HashMap;

use crate::dkim::test_support::{KeyDns, signature_fields};
use crate::dkim::{ReloadableSigner, Signer};

/// A routing sink over `root` that DKIM-signs with a fresh key, and the DNS
/// record that key is published under.
fn signed_sink(root: &std::path::Path, directory: DirectoryHandle) -> (SplitDelivery, String) {
	let (pem, record) = crate::dkim::generate_key().expect("key");
	let key_file = root.join("sel.key");
	std::fs::write(&key_file, pem).expect("write key");
	let default = ReloadableSigner::new(Arc::new(Signer::load("sel", &key_file).expect("load")));
	let signer = crate::dkim::PerDomainSigner::new(default, Vec::new());
	let split = SplitDelivery::new(root, directory)
		.expect("sink")
		.with_signer(signer);
	(split, record)
}

/// The directory the tests deliver into: one account at the hosted domain.
fn example_directory() -> DirectoryHandle {
	DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), "alice".to_string())],
	))
}

/// The failure report queued under `root`: the one entry with a null
/// reverse-path. Exactly one must be queued.
fn failure_report(root: &std::path::Path) -> Vec<u8> {
	let spool = FsSpool::open(root).expect("spool");
	let reports: Vec<Vec<u8>> = spool
		.list()
		.expect("ids")
		.into_iter()
		.map(|id| spool.load(id).expect("load"))
		.filter(|entry| entry.envelope.reverse_path.is_empty())
		.map(|entry| entry.data)
		.collect();
	assert_eq!(reports.len(), 1, "one failure report is queued");
	reports.into_iter().next().expect("report")
}

/// Deliver a message from `postmaster@<host>` with that same From to a
/// remote recipient; return the queued bytes and the signer's DNS record.
fn queued_from_host(host: &str) -> (Vec<u8>, String) {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, record) = signed_sink(dir.path(), example_directory());
	split
		.deliver(AcceptedMessage {
			reverse_path: format!("postmaster@{host}"),
			recipients: vec!["rua@elsewhere.net".into()],
			data: format!("From: postmaster@{host}\r\nSubject: report\r\n\r\nbody\r\n")
				.into_bytes(),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: false,
			no_dsn: Vec::new(),
		})
		.expect("deliver");
	let spool = FsSpool::open(dir.path()).expect("spool");
	let id = spool.list().expect("ids")[0];
	(spool.load(id).expect("load").data, record)
}

#[tokio::test]
async fn a_report_from_the_host_name_is_signed_for_the_hosted_parent_and_aligns() {
	let (data, record) = queued_from_host("mail.example.org");
	assert_eq!(signature_fields(&data)[0].1, "example.org");
	let dns = KeyDns(HashMap::from([
		("sel._domainkey.example.org".to_string(), vec![record]),
		(
			"_dmarc.mail.example.org".to_string(),
			vec!["v=DMARC1; p=reject".to_string()],
		),
		(
			"_dmarc.example.org".to_string(),
			vec!["v=DMARC1; p=reject".to_string()],
		),
	]));
	let dkim = crate::dkim::verify_message(&dns, &data).await;
	assert_eq!(dkim[0].outcome, crate::dkim::DkimOutcome::Pass);
	let dmarc = crate::dmarc::evaluate(
		&dns,
		"mail.example.org",
		(crate::spf::SpfOutcome::None, None),
		&dkim,
	)
	.await;
	assert_eq!(dmarc, crate::dmarc::DmarcOutcome::Pass);
}

#[test]
fn a_host_name_with_no_hosted_parent_keeps_the_envelope_domain() {
	let (data, _) = queued_from_host("mail.unrelated.net");
	assert_eq!(signature_fields(&data)[0].1, "mail.unrelated.net");
}

#[test]
fn a_sieve_refusal_report_is_signed_for_the_recipients_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let account_dir = dir.path().join("accounts").join("alice");
	std::fs::create_dir_all(&account_dir).expect("mkdir");
	std::fs::write(account_dir.join("filter.sieve"), "reject \"no thanks\";").expect("filter");
	let (split, _) = signed_sink(dir.path(), example_directory());
	split
		.deliver(AcceptedMessage {
			reverse_path: "sender@elsewhere.net".into(),
			recipients: vec!["alice@example.org".into()],
			data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: true,
			no_dsn: Vec::new(),
		})
		.expect("deliver");
	assert_eq!(
		signature_fields(&failure_report(dir.path()))[0].1,
		"example.org"
	);
}

#[test]
fn a_mailbox_full_report_is_signed_for_the_recipients_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, _) = signed_sink(dir.path(), example_directory());
	let split = split.with_quota(1);
	split
		.deliver(AcceptedMessage {
			reverse_path: "sender@elsewhere.net".into(),
			recipients: vec!["alice@example.org".into(), "bob@elsewhere.net".into()],
			data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: false,
			no_dsn: Vec::new(),
		})
		.expect("deliver");
	assert_eq!(
		signature_fields(&failure_report(dir.path()))[0].1,
		"example.org"
	);
}

#[test]
fn a_forwarding_loop_bounce_is_signed_for_the_recipients_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_forwards([(
			"alice".to_string(),
			(vec!["ext@other.example".to_string()], true),
		)]),
	);
	let (split, _) = signed_sink(dir.path(), directory);
	// The message already names alice in Delivered-To, so forwarding it again loops.
	split
		.deliver(AcceptedMessage {
			reverse_path: "sender@elsewhere.net".into(),
			recipients: vec!["alice@example.org".into()],
			data: b"Delivered-To: alice@example.org\r\nSubject: hi\r\n\r\nbody\r\n".to_vec(),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: false,
			no_dsn: Vec::new(),
		})
		.expect("deliver");
	assert_eq!(
		signature_fields(&failure_report(dir.path()))[0].1,
		"example.org"
	);
}

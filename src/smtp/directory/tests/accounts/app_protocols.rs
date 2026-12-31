//! An app password limited to some protocols opens those and no other, and
//! never one its account may not use.

use super::*;
use crate::config::Protocol;
use crate::directory_store::AppPassword;
use crate::directory_store::app_passwords::protocols::{parse_list, warnings};
use crate::test_support::fixtures;

/// The protocols a mail or file client signs in on.
const CLIENT: [Protocol; 7] = [
	Protocol::Submission,
	Protocol::Submissions,
	Protocol::Imap,
	Protocol::Imaps,
	Protocol::Pop3s,
	Protocol::ManageSieve,
	Protocol::WebDav,
];

/// `alice` with one app password limited to `protocols`.
fn directory(protocols: Option<Vec<Protocol>>) -> Directory {
	Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), "alice".to_string())],
	)
	.with_password_hashes([(
		"alice".to_string(),
		crate::smtp::auth::tests::base::hash(fixtures::password()),
	)])
	.with_app_passwords([(
		"alice".to_string(),
		AppPassword {
			label: "device".to_string(),
			hash: crate::smtp::auth::tests::base::hash(fixtures::second_password()),
			number: 0,
			rotated_from: 0,
			expires_at: None,
			ip_cidr: None,
			save_sent: None,
			account_id: None,
			protocols,
			created_at: None,
		},
	)])
}

/// The client protocols `directory`'s app password opens.
fn opened(directory: &Directory) -> Vec<Protocol> {
	CLIENT
		.into_iter()
		.filter(|&protocol| {
			directory
				.authenticate("alice", fixtures::second_password(), protocol)
				.is_some()
		})
		.collect()
}

#[test]
fn each_protocol_opens_alone_under_its_own_restriction() {
	for only in CLIENT {
		assert_eq!(opened(&directory(Some(vec![only]))), vec![only]);
	}
	assert_eq!(opened(&directory(None)), CLIENT.to_vec());
}

#[test]
fn send_only_opens_submission_and_nothing_that_reads() {
	let list = parse_list("send-only").expect("parse");
	assert_eq!(
		opened(&directory(list)),
		vec![Protocol::Submission, Protocol::Submissions]
	);
}

#[test]
fn the_account_list_and_the_credential_list_only_narrow() {
	let directory = directory(Some(vec![Protocol::Imaps, Protocol::Pop3s]))
		.with_allowed_protocols([("alice".to_string(), vec![Protocol::Imaps, Protocol::Imap])]);
	assert_eq!(opened(&directory), vec![Protocol::Imaps]);
}

#[test]
fn the_names_are_read_and_the_wrong_ones_refused() {
	assert_eq!(parse_list("all"), Ok(None));
	assert_eq!(
		parse_list("manage-sieve, webdav,manage-sieve"),
		Ok(Some(vec![Protocol::ManageSieve, Protocol::WebDav]))
	);
	for refused in ["", "imaps,", "fax", "all,imaps", "api,send-only"] {
		assert!(parse_list(refused).is_err(), "{refused:?}");
	}
	let error = parse_list("fax").expect_err("unknown");
	assert!(error.contains("manage-sieve"), "{error}");
}

#[test]
fn a_protocol_the_account_may_not_use_is_warned_about() {
	let found = warnings(
		"alice",
		&[Protocol::Imaps, Protocol::Pop3s, Protocol::Api],
		|protocol| protocol == Protocol::Imaps,
	);
	assert_eq!(found.len(), 2, "{found:?}");
	assert!(found[0].contains("pop3s"), "{found:?}");
	assert!(found[1].contains("api"), "{found:?}");
}

#[test]
fn a_list_that_submits_with_smtp_alone_is_warned_about() {
	let found = warnings("alice", &[Protocol::Smtp, Protocol::Imaps], |_| true);
	assert_eq!(found.len(), 1, "{found:?}");
	assert!(found[0].contains("`smtp`"), "{found:?}");
	let send_only = parse_list("send-only").expect("parse").expect("a list");
	assert!(warnings("alice", &send_only, |_| true).is_empty());
}

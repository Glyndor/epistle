//! The `X-Epistle-Alias` field of a stored copy: written by the server
//! from the envelope, never taken from the message.

use super::base::message;
use super::trace::{fields, stored};
use super::*;
use crate::smtp::directory::AliasSpec;

fn directory_with(members: &[(&str, &str)], aliases: &[(&str, &[&str])]) -> DirectoryHandle {
	DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			members
				.iter()
				.map(|(address, account)| (address.to_string(), account.to_string())),
		)
		.with_aliases(aliases.iter().map(|(alias, members)| {
			(
				alias.to_string(),
				AliasSpec {
					members: members.iter().map(|member| member.to_string()).collect(),
					senders: Vec::new(),
					hidden: false,
					list_id: None,
				},
			)
		})),
	)
}

fn shared() -> DirectoryHandle {
	directory_with(
		&[("shared@example.org", "shared")],
		&[
			("empresa-a@example.org", &["shared@example.org"]),
			("empresa-b@example.org", &["shared@example.org"]),
		],
	)
}

fn deliver_to(directory: DirectoryHandle, recipients: &[&str], data: &str) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory).expect("delivery");
	let mut inbound = message(recipients);
	inbound.data = data.as_bytes().to_vec();
	delivery.deliver(inbound).expect("delivered");
	dir
}

#[test]
fn the_copy_names_the_alias_the_envelope_reached_even_when_to_lacks_it() {
	let dir = deliver_to(
		shared(),
		&["empresa-a@example.org"],
		"To: someone@elsewhere.example\r\nSubject: hi\r\n\r\nbody\r\n",
	);
	let copies = stored(dir.path(), "shared");
	assert_eq!(copies.len(), 1);
	let copy = &copies[0];
	assert_eq!(fields(copy, "x-epistle-alias"), 1, "{copy}");
	assert!(
		copy.contains("\r\nX-Epistle-Alias: empresa-a@example.org\r\n"),
		"{copy}"
	);
	assert!(
		copy.contains("Delivered-To: shared@example.org\r\n"),
		"Delivered-To keeps naming the member: {copy}"
	);
}

#[test]
fn a_forged_alias_field_is_replaced_by_the_servers_own() {
	let forged = "X-Epistle-Alias: empresa-b@example.org\r\nx-epistle-alias:\r\n empresa-b@example.org\r\nSubject: hi\r\n\r\nX-Epistle-Alias: in the body stays\r\n";
	let dir = deliver_to(shared(), &["empresa-a@example.org"], forged);
	let copy = &stored(dir.path(), "shared")[0];
	assert_eq!(fields(copy, "x-epistle-alias"), 1, "{copy}");
	assert!(
		copy.contains("X-Epistle-Alias: empresa-a@example.org\r\n"),
		"{copy}"
	);
	assert!(!copy.contains("empresa-b@example.org"), "{copy}");
	assert!(
		copy.ends_with("\r\n\r\nX-Epistle-Alias: in the body stays\r\n"),
		"{copy}"
	);
}

#[test]
fn a_forged_alias_field_on_a_direct_delivery_is_removed() {
	let dir = deliver_to(
		shared(),
		&["shared@example.org"],
		"X-Epistle-Alias: empresa-a@example.org\r\nSubject: hi\r\n\r\nbody\r\n",
	);
	let copy = &stored(dir.path(), "shared")[0];
	assert_eq!(fields(copy, "x-epistle-alias"), 0, "{copy}");
}

#[test]
fn two_aliases_of_one_account_give_one_copy_with_a_field_each() {
	let dir = deliver_to(
		shared(),
		&[
			"empresa-b@example.org",
			"empresa-a@example.org",
			"empresa-b@example.org",
		],
		"Subject: hi\r\n\r\nbody\r\n",
	);
	let copies = stored(dir.path(), "shared");
	assert_eq!(copies.len(), 1, "{copies:?}");
	let copy = &copies[0];
	assert_eq!(fields(copy, "x-epistle-alias"), 2, "{copy}");
	let first = copy
		.find("X-Epistle-Alias: empresa-b@example.org")
		.expect("b");
	let second = copy
		.find("X-Epistle-Alias: empresa-a@example.org")
		.expect("a");
	assert!(first < second, "envelope order: {copy}");
}

#[test]
fn an_alias_is_recorded_even_when_the_account_was_also_addressed_directly() {
	let dir = deliver_to(
		shared(),
		&["shared@example.org", "empresa-a@example.org"],
		"Subject: hi\r\n\r\nbody\r\n",
	);
	let copy = &stored(dir.path(), "shared")[0];
	assert!(
		copy.contains("X-Epistle-Alias: empresa-a@example.org\r\n"),
		"{copy}"
	);
}

#[test]
fn each_account_copy_names_only_its_own_alias() {
	let directory = directory_with(
		&[("alice@example.org", "alice"), ("bob@example.org", "bob")],
		&[
			("uno@example.org", &["alice@example.org"]),
			("dos@example.org", &["bob@example.org"]),
		],
	);
	let dir = deliver_to(
		directory,
		&["uno@example.org", "dos@example.org"],
		"Subject: hi\r\n\r\nbody\r\n",
	);
	let alice = &stored(dir.path(), "alice")[0];
	let bob = &stored(dir.path(), "bob")[0];
	assert!(
		alice.contains("X-Epistle-Alias: uno@example.org\r\n") && !alice.contains("dos@"),
		"{alice}"
	);
	assert!(
		bob.contains("X-Epistle-Alias: dos@example.org\r\n") && !bob.contains("uno@"),
		"{bob}"
	);
}

#[test]
fn a_full_alias_member_is_still_reported_by_its_own_address() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), shared())
		.expect("delivery")
		.with_quota(1);
	let refused = delivery.deliver(message(&["empresa-a@example.org"]));
	assert!(
		matches!(&refused, Err(SinkError::MailboxFull(address)) if address == "shared@example.org"),
		"{refused:?}"
	);
}

#[test]
fn an_alias_reached_through_a_domain_alias_names_its_canonical_address() {
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("shared@example.org".to_string(), "shared".to_string())],
		)
		.with_domain_aliases([("alias.example.org".to_string(), "example.org".to_string())])
		.with_aliases([(
			"empresa-a@example.org".to_string(),
			AliasSpec {
				members: vec!["shared@example.org".into()],
				senders: Vec::new(),
				hidden: false,
				list_id: None,
			},
		)]),
	);
	let dir = deliver_to(
		directory,
		&["empresa-a@alias.example.org"],
		"Subject: hi\r\n\r\nbody\r\n",
	);
	let copy = &stored(dir.path(), "shared")[0];
	assert!(
		copy.contains("X-Epistle-Alias: empresa-a@example.org\r\n"),
		"{copy}"
	);
}

#[test]
fn one_alias_named_two_ways_is_one_field() {
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("shared@example.org".to_string(), "shared".to_string())],
		)
		.with_domain_aliases([("alias.example.org".to_string(), "example.org".to_string())])
		.with_aliases([(
			"empresa-a@example.org".to_string(),
			AliasSpec {
				members: vec!["shared@example.org".into()],
				senders: Vec::new(),
				hidden: false,
				list_id: None,
			},
		)]),
	);
	let dir = deliver_to(
		directory,
		&["empresa-a@example.org", "empresa-a@alias.example.org"],
		"Subject: hi\r\n\r\nbody\r\n",
	);
	let copy = &stored(dir.path(), "shared")[0];
	assert_eq!(fields(copy, "x-epistle-alias"), 1, "{copy}");
}

#[test]
fn a_postmaster_routed_to_another_domain_names_no_alias() {
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["aaa.example".to_string(), "example.org".to_string()],
			[("shared@example.org".to_string(), "shared".to_string())],
		)
		.with_aliases([(
			"postmaster@aaa.example".to_string(),
			AliasSpec {
				members: vec!["shared@example.org".into()],
				senders: Vec::new(),
				hidden: false,
				list_id: None,
			},
		)]),
	);
	let dir = deliver_to(
		directory,
		&["postmaster@example.org"],
		"Subject: hi\r\n\r\nbody\r\n",
	);
	let copy = &stored(dir.path(), "shared")[0];
	assert_eq!(fields(copy, "x-epistle-alias"), 0, "{copy}");
}

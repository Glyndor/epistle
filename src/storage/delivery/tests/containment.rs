//! Delivery builds its own paths, so a hostile account or mailbox name must
//! stop there instead of depending on the caller having validated it.

use super::base::{directory, message};
use super::*;

fn listing(dir: &std::path::Path) -> Vec<String> {
	let mut names: Vec<String> = fs::read_dir(dir)
		.expect("read_dir")
		.map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
		.collect();
	names.sort();
	names
}

/// The messages (`.eml` files) in a mailbox's `new/` directory.
fn messages(dir: &std::path::Path) -> usize {
	listing(dir)
		.iter()
		.filter(|name| name.ends_with(".eml"))
		.count()
}

fn sink() -> (tempfile::TempDir, std::path::PathBuf, LocalDelivery) {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().join("data");
	fs::create_dir_all(&data).expect("data dir");
	let sink = LocalDelivery::new(&data, directory()).expect("delivery");
	(outer, data, sink)
}

#[test]
fn a_traversing_account_name_delivers_nowhere() {
	let (outer, data, sink) = sink();
	for (case, account) in ["../evil", "..", "a/b", ""].into_iter().enumerate() {
		let error = sink
			.deliver_to_account(account, None, b"x", &[], uuid::Uuid::now_v7())
			.expect_err("a hostile account must not receive mail");
		assert_eq!(
			error.kind(),
			std::io::ErrorKind::InvalidInput,
			"account case {case}"
		);
	}
	assert_eq!(listing(outer.path()), ["data"]);
	assert_eq!(listing(&data), ["accounts"]);
	assert!(listing(&data.join("accounts")).is_empty());
}

#[test]
fn a_traversing_mailbox_name_delivers_nowhere() {
	let (outer, data, sink) = sink();
	for mailbox in ["../x", "..", ".", "a//b", "/b", "../../evil"] {
		let error = sink
			.deliver_to_account("alice", Some(mailbox), b"x", &[], uuid::Uuid::now_v7())
			.expect_err(mailbox);
		assert_eq!(
			error.kind(),
			std::io::ErrorKind::InvalidInput,
			"{mailbox:?}"
		);
	}
	assert_eq!(listing(outer.path()), ["data"]);
	assert_eq!(listing(&data), ["accounts"]);
	assert_eq!(listing(&data.join("accounts")), ["alice"]);
	let folders = listing(&data.join("accounts/alice/folders"));
	assert!(
		folders
			.iter()
			.all(|name| !name.contains('x') || name == "Sent"),
		"no stray folder was created: {folders:?}"
	);
}

#[test]
fn a_named_mailbox_still_receives_mail() {
	let (_outer, data, sink) = sink();
	sink.deliver_to_account(
		"alice",
		Some("Projects..2024"),
		b"x",
		&[],
		uuid::Uuid::now_v7(),
	)
	.expect("deliver");
	assert_eq!(
		messages(&data.join("accounts/alice/folders/Projects..2024/new")),
		1
	);
}

#[test]
fn a_hierarchical_mailbox_receives_mail_with_its_superiors_made() {
	let (_outer, data, sink) = sink();
	sink.deliver_to_account("alice", Some("Lists/Rust"), b"x", &[], uuid::Uuid::now_v7())
		.expect("deliver");
	let folders = data.join("accounts/alice/folders");
	assert_eq!(messages(&folders.join("Lists&AC8-Rust/new")), 1);
	assert!(folders.join("Lists/new").is_dir(), "the superior exists");
	assert_eq!(
		crate::imap::mailbox::list(&data, "alice")
			.into_iter()
			.filter(|name| name.starts_with("Lists"))
			.collect::<Vec<_>>(),
		["Lists", "Lists/Rust"]
	);
}

#[test]
fn a_routing_rule_may_name_a_hierarchical_mailbox() {
	let (_outer, data, sink) = sink();
	sink.deliver_routed(&message(&["alice@example.org"]), Some("Lists/Rust"))
		.expect("deliver");
	let folders = data.join("accounts/alice/folders");
	assert_eq!(messages(&folders.join("Lists&AC8-Rust/new")), 1);
	for unsafe_name in ["Lists//Rust", "/Rust", "Lists/.x", "../x"] {
		assert!(
			sink.deliver_routed(&message(&["alice@example.org"]), Some(unsafe_name))
				.is_err(),
			"{unsafe_name:?}"
		);
	}
}

#[test]
fn the_filter_of_a_traversing_account_is_not_read() {
	let (_outer, data, sink) = sink();
	fs::create_dir_all(data.join("evil")).expect("evil dir");
	fs::write(data.join("evil/filter.sieve"), "keep;").expect("filter");
	let msg = message(&["alice@example.org"]);
	assert!(sink.sieve_outcome("../evil", &msg, &[]).is_none());
	fs::create_dir_all(data.join("accounts/alice")).expect("alice dir");
	fs::write(data.join("accounts/alice/filter.sieve"), "keep;").expect("filter");
	assert!(sink.sieve_outcome("alice", &msg, &[]).is_some());
}

#[test]
fn directory_style_account_names_get_defaults_and_receive_mail() {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().join("data");
	fs::create_dir_all(&data).expect("data dir");
	let directory = DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[
			("john@example.org".to_string(), "john.doe".to_string()),
			("smith@example.org".to_string(), "J_Smith".to_string()),
		],
	));
	let sink = LocalDelivery::new(&data, directory).expect("delivery");
	for (address, account) in [
		("john@example.org", "john.doe"),
		("smith@example.org", "J_Smith"),
	] {
		sink.deliver_routed(&message(&[address]), None)
			.expect("deliver");
		let new_dir = data.join("accounts").join(account).join("new");
		assert_eq!(messages(&new_dir), 1, "one message in the inbox");
		assert_eq!(
			crate::imap::mailbox::list(&data, account),
			["INBOX", "Archive", "Drafts", "Rejects", "Sent", "Trash"]
		);
	}
}

#[test]
fn a_routing_mailbox_is_levels_of_the_safe_alphabet() {
	for name in ["Junk", "Lists/Rust", "a b/c-d_e"] {
		assert!(io::is_safe_mailbox(name), "{name:?}");
	}
	for name in [
		"",
		"/",
		"Lists//Rust",
		"/Rust",
		"Rust/",
		"a/.b",
		"a/b.c",
		"../x",
	] {
		assert!(!io::is_safe_mailbox(name), "{name:?}");
	}
	assert!(
		!io::is_safe_mailbox(&format!("{}a", "a/".repeat(32))),
		"over 64 bytes"
	);
	assert!(io::is_safe_mailbox(&"a".repeat(64)));
}

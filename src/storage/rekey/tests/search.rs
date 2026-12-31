//! A rekey does not seal the search index file by file: it discards it, and the
//! account is marked for a rebuild that the background pass runs.

use std::path::Path;

use super::fixture::fixture;
use super::*;

fn segment_count(root: &Path) -> usize {
	std::fs::read_dir(crate::search::index_dir(root))
		.map(|entries| {
			entries
				.flatten()
				.filter(|entry| entry.file_name().to_string_lossy().starts_with("segment-"))
				.count()
		})
		.unwrap_or(0)
}

#[test]
fn a_rekey_discards_the_search_index_and_marks_the_account_for_a_rebuild() {
	let fx = fixture();
	let crypto = fx.crypto();
	fx.store("alice", "new/0001.eml", b"alice one");
	let root = fx.data_dir().join("accounts").join("alice");
	crate::search::set_enabled(true);
	let keying = crate::search::Keying::for_binding(
		&crypto,
		"alice",
		"00000000-0000-7000-8000-000000000003",
	)
	.expect("keying");
	let entries = [crate::search::Entry::Indexed {
		id: uuid::Uuid::from_u128(1),
		text: "alice one",
	}];
	crate::search::write_at(&root, &keying, &crypto, &entries).expect("index");
	assert_eq!(segment_count(&root), 1);

	let target = target_for(&crypto, "alice", Direction::Forward).expect("owner");
	rekey_account(
		&crypto,
		fx.data_dir(),
		"alice",
		&target,
		false,
		&mut NoHooks,
	)
	.expect("rekey");

	assert_eq!(segment_count(&root), 0);
	assert!(crate::search::needs_rebuild(&root));
}

#[test]
fn a_message_is_still_found_after_the_account_is_rekeyed() {
	let fx = fixture();
	let crypto = fx.crypto();
	let server = fx.server_only();
	crate::imap::mailbox::ensure_defaults(fx.data_dir(), "alice").expect("defaults");
	// The search key is bound to the account identifier in its marker file,
	// which the directory store writes when it issues the identifier.
	let marker = fx
		.data_dir()
		.join("accounts")
		.join("alice")
		.join("account.id");
	std::fs::write(
		&marker,
		format!("{}\n", crate::directory_store::AccountId::new()),
	)
	.expect("marker");
	crate::search::set_enabled(true);
	let body = b"From: a@example.org\r\nTo: b@example.org\r\nSubject: note\r\n\r\nzanzibarquokka body text\r\n";
	let id = crate::imap::mailbox::append(fx.data_dir(), "alice", "INBOX", &[], body, &server)
		.expect("append");
	crate::search::indexer::drain_account(fx.data_dir(), "alice", &server, false)
		.expect("drain before rekey");

	let target = target_for(&crypto, "alice", Direction::Forward).expect("owner");
	rekey_account(
		&crypto,
		fx.data_dir(),
		"alice",
		&target,
		false,
		&mut NoHooks,
	)
	.expect("rekey");
	crate::search::indexer::drain_account(fx.data_dir(), "alice", &crypto, false)
		.expect("drain after rekey");

	let found = crate::search::query::text_candidates(
		&crate::util::path_component::AccountName::new("alice")
			.expect("name")
			.root(fx.data_dir())
			.expect("root"),
		&crypto,
		&["zanzibarquokka"],
	)
	.expect("the index answers");
	assert!(found.contains(&id));
}

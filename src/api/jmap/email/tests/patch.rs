//! Tests for the PatchObject paths of an `Email/set` update.

use serde_json::{Value, json};

use super::*;
use crate::imap::mailbox::{self, Flag};
use crate::storage::MessageCrypto;

fn state(dir: &std::path::Path) -> ApiState {
	let spool = crate::storage::FsSpool::open(dir).expect("spool");
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	ApiState::new(
		&crate::smtp::auth::tests::base::hash(crate::smtp::auth::tests::base::fixture_password()),
		dir.to_path_buf(),
		vec!["example.org".to_string()],
		store,
		spool,
	)
}

fn seed(dir: &std::path::Path, flags: &[&str]) -> uuid::Uuid {
	let flags: Vec<Flag> = flags
		.iter()
		.map(|f| keyword_to_flag(f).expect("flag"))
		.collect();
	mailbox::append(
		dir,
		"alice",
		"INBOX",
		&flags,
		b"Subject: hi\r\n\r\nbody\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append")
}

/// The sorted JMAP keywords of each message stored in `name`.
fn stored(dir: &std::path::Path, name: &str) -> Vec<Vec<String>> {
	let Ok(snapshot) = mailbox::Snapshot::open(dir, "alice", name, &MessageCrypto::disabled())
	else {
		return Vec::new();
	};
	snapshot
		.messages()
		.map(|m| {
			let mut keywords: Vec<String> = m
				.flags
				.iter()
				.filter_map(crate::api::jmap::objects::jmap_keyword)
				.collect();
			keywords.sort();
			keywords
		})
		.collect()
}

fn update(state: &ApiState, id: uuid::Uuid, patch: Value) -> Result<(), &'static str> {
	apply_email_update(
		state,
		"alice",
		&id.to_string(),
		&patch,
		&mut crate::antispam::training_queue::LessonBudget::new(),
	)
}

#[test]
fn keyword_paths_add_and_remove_only_the_named_keywords() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged", "$Forwarded"]);

	update(&state, id, json!({ "keywords/$seen": true })).expect("add");
	assert_eq!(
		stored(dir.path(), "INBOX"),
		[["$Forwarded", "$flagged", "$seen"]]
	);

	// Keyword names match without regard to case, and removing one the
	// message does not have changes nothing.
	update(
		&state,
		id,
		json!({ "keywords/$forwarded": null, "keywords/$seen": null, "keywords/$draft": null }),
	)
	.expect("remove");
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
}

#[test]
fn null_keywords_empties_the_set() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$seen"]);

	update(&state, id, json!({ "keywords": null })).expect("reset");
	assert_eq!(stored(dir.path(), "INBOX"), [Vec::<String>::new()]);
}

#[test]
fn mailbox_paths_move_the_message_and_keyword_paths_travel_with_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(
		&state,
		id,
		json!({ "mailboxIds/inbox": null, "mailboxIds/Archive": true, "keywords/$seen": true }),
	)
	.expect("move");
	assert!(stored(dir.path(), "INBOX").is_empty());
	assert_eq!(stored(dir.path(), "Archive"), [["$flagged", "$seen"]]);
}

#[test]
fn an_escaped_mailbox_path_names_the_child_mailbox() {
	let patch = json!({ "mailboxIds/INBOX": null, "mailboxIds/Work~1Plan~0b": true });
	let parsed = super::super::patch::EmailPatch::parse(&patch).expect("parse");
	assert_eq!(
		parsed.target_mailbox("INBOX"),
		Ok(Some("Work/Plan~b".to_string()))
	);
}

#[test]
fn a_refused_patch_leaves_the_message_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	for (patch, error) in [
		(json!({ "subject": "new" }), "invalidPatch"),
		(json!({ "keyword/$seen": true }), "invalidPatch"),
		(json!({ "keywords/$seen/x": true }), "invalidPatch"),
		(json!({ "keywords/$seen~": true }), "invalidPatch"),
		(json!({ "keywords/a~2": true }), "invalidPatch"),
		(
			json!({ "keywords": { "$seen": true }, "keywords/$draft": true }),
			"invalidPatch",
		),
		(
			json!({ "mailboxIds": { "Junk": true }, "mailboxIds/INBOX": null }),
			"invalidPatch",
		),
		(
			json!({ "keywords/$seen": true, "unknown": 1 }),
			"invalidPatch",
		),
		(json!([]), "invalidPatch"),
		(json!({ "keywords": "$seen" }), "invalidProperties"),
		(
			json!({ "keywords": { "$seen": "yes" } }),
			"invalidProperties",
		),
		(json!({ "keywords/$seen": false }), "invalidProperties"),
		(json!({ "keywords/bad keyword": true }), "invalidProperties"),
		(json!({ "mailboxIds/INBOX": null }), "invalidProperties"),
		(json!({ "mailboxIds/Junk": true }), "tooManyMailboxes"),
		(
			json!({ "mailboxIds": { "Archive": true, "Junk": true } }),
			"tooManyMailboxes",
		),
		(json!({ "mailboxIds": "Archive" }), "invalidProperties"),
		(json!({ "mailboxIds": ["Archive"] }), "invalidProperties"),
	] {
		assert_eq!(update(&state, id, patch.clone()), Err(error), "{patch}");
		assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]], "{patch}");
		assert!(stored(dir.path(), "Junk").is_empty(), "{patch}");
	}
}

#[test]
fn a_whole_keywords_object_replaces_the_set() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged", "$Forwarded"]);

	update(&state, id, json!({ "keywords": { "$seen": true } })).expect("replace");
	assert_eq!(stored(dir.path(), "INBOX"), [["$seen"]]);
}

#[test]
fn whole_keywords_deduplicate_case_insensitive_spellings() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(
		&state,
		id,
		json!({ "keywords": { "$seen": true, "$SEEN": true } }),
	)
	.expect("replace");
	assert_eq!(stored(dir.path(), "INBOX"), [["$seen"]]);
}

#[test]
fn an_empty_whole_keywords_object_clears_the_set() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(&state, id, json!({ "keywords": {} })).expect("clear");
	assert_eq!(stored(dir.path(), "INBOX"), [Vec::<String>::new()]);
}

#[test]
fn a_false_member_in_a_whole_keywords_object_is_skipped() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(
		&state,
		id,
		json!({ "keywords": { "$seen": true, "$flagged": false } }),
	)
	.expect("replace");
	assert_eq!(stored(dir.path(), "INBOX"), [["$seen"]]);
}

#[test]
fn a_keyword_path_sets_a_system_keyword_in_any_case() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(&state, id, json!({ "keywords/$SEEN": true })).expect("set");
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged", "$seen"]]);
}

#[test]
fn a_keyword_path_clears_a_system_keyword_in_any_case() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$seen", "$flagged"]);

	update(&state, id, json!({ "keywords/$SEEN": null })).expect("clear");
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
}

#[test]
fn a_keyword_path_clears_a_custom_keyword_in_any_case() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$Forwarded"]);

	update(&state, id, json!({ "keywords/$forwarded": null })).expect("clear");
	assert_eq!(stored(dir.path(), "INBOX"), [Vec::<String>::new()]);
}

#[test]
fn a_null_member_in_a_whole_keywords_object_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	assert_eq!(
		update(&state, id, json!({ "keywords": { "$seen": null } })),
		Err("invalidProperties")
	);
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
}

#[test]
fn a_false_member_in_a_whole_mailbox_ids_object_is_skipped() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &[]);

	update(
		&state,
		id,
		json!({ "mailboxIds": { "Archive": true, "INBOX": false } }),
	)
	.expect("move");
	assert!(stored(dir.path(), "INBOX").is_empty());
	assert_eq!(stored(dir.path(), "Archive"), [Vec::<String>::new()]);
}

#[test]
fn a_keyword_path_naming_a_stored_keyword_adds_no_duplicate() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$Forwarded"]);

	update(&state, id, json!({ "keywords/$forwarded": true })).expect("set");
	assert_eq!(stored(dir.path(), "INBOX"), [["$Forwarded"]]);
}

#[test]
fn a_move_alone_carries_the_flags_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(
		&state,
		id,
		json!({ "mailboxIds/inbox": null, "mailboxIds/Archive": true }),
	)
	.expect("move");
	assert!(stored(dir.path(), "INBOX").is_empty());
	assert_eq!(stored(dir.path(), "Archive"), [["$flagged"]]);
}

#[test]
fn a_move_into_two_mailboxes_is_refused_and_the_message_stays() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	assert_eq!(
		update(
			&state,
			id,
			json!({ "mailboxIds/INBOX": null, "mailboxIds/Archive": true, "mailboxIds/Junk": true }),
		),
		Err("tooManyMailboxes")
	);
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
	assert!(stored(dir.path(), "Archive").is_empty());
	assert!(stored(dir.path(), "Junk").is_empty());
}

#[test]
fn an_escaped_tilde_zero_one_decodes_to_tilde_one() {
	let patch = json!({ "mailboxIds/Work~01": true, "mailboxIds/inbox": null });
	let parsed = super::super::patch::EmailPatch::parse(&patch).expect("parse");
	assert_eq!(
		parsed.target_mailbox("INBOX"),
		Ok(Some("Work~1".to_string()))
	);
}

#[test]
fn naming_the_current_mailbox_is_not_a_move() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(&state, id, json!({ "mailboxIds/inbox": true })).expect("same mailbox");
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
	assert!(stored(dir.path(), "Junk").is_empty());
}

#[test]
fn a_whole_mailbox_id_moves_and_keeps_flags() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(&state, id, json!({ "mailboxIds": { "Archive": true } })).expect("move");
	assert!(stored(dir.path(), "INBOX").is_empty());
	assert_eq!(stored(dir.path(), "Archive"), [["$flagged"]]);
}

#[test]
fn a_whole_mailbox_id_naming_the_current_mailbox_is_not_a_move() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(&state, id, json!({ "mailboxIds": { "INBOX": true } })).expect("same mailbox");
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
	assert!(stored(dir.path(), "Junk").is_empty());
}

#[test]
fn a_whole_mailbox_ids_without_a_mailbox_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	for patch in [
		json!({ "mailboxIds": {} }),
		json!({ "mailboxIds": null }),
		json!({ "mailboxIds": { "INBOX": false } }),
	] {
		assert_eq!(
			update(&state, id, patch.clone()),
			Err("invalidProperties"),
			"{patch}"
		);
		assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]], "{patch}");
		assert!(stored(dir.path(), "Junk").is_empty(), "{patch}");
	}
}

#[test]
fn a_whole_keywords_object_past_the_cap_is_refused_and_nothing_changes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);
	let cap = crate::imap::keyword::MAX_KEYWORDS_PER_MESSAGE;
	let members: serde_json::Map<String, Value> = (0..=cap)
		.map(|n| (format!("$kw{n}"), json!(true)))
		.collect();

	assert_eq!(
		update(&state, id, json!({ "keywords": Value::Object(members) })),
		Err("invalidProperties")
	);
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
}

#[test]
fn a_keyword_past_the_cap_is_refused_and_nothing_changes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let cap = crate::imap::keyword::MAX_KEYWORDS_PER_MESSAGE;
	let names: Vec<String> = (1..=cap).map(|n| format!("$kw{n}")).collect();
	let refs: Vec<&str> = names.iter().map(String::as_str).collect();
	let id = seed(dir.path(), &refs);
	let before = stored(dir.path(), "INBOX");

	assert_eq!(
		update(&state, id, json!({ "keywords/$extra": true })),
		Err("invalidProperties")
	);
	assert_eq!(stored(dir.path(), "INBOX"), before);
}

#[test]
fn a_keyword_that_fills_the_cap_is_accepted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let cap = crate::imap::keyword::MAX_KEYWORDS_PER_MESSAGE;
	let names: Vec<String> = (1..cap).map(|n| format!("$kw{n}")).collect();
	let refs: Vec<&str> = names.iter().map(String::as_str).collect();
	let id = seed(dir.path(), &refs);

	update(&state, id, json!({ "keywords/$extra": true })).expect("fills the cap");
	assert_eq!(stored(dir.path(), "INBOX")[0].len(), cap);
}

#[test]
fn an_empty_keyword_name_is_refused_and_stores_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	assert_eq!(
		update(&state, id, json!({ "keywords/": true })),
		Err("invalidProperties")
	);
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
}

#[test]
fn removing_the_source_and_naming_it_in_another_case_is_not_a_move() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	update(
		&state,
		id,
		json!({ "mailboxIds/INBOX": null, "mailboxIds/inbox": true }),
	)
	.expect("same mailbox");
	assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]]);
	assert!(stored(dir.path(), "Junk").is_empty());
}

#[test]
fn a_stray_tilde_in_a_pointer_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path());
	let id = seed(dir.path(), &["$flagged"]);

	for patch in [
		json!({ "mailboxIds/Work~2": true, "mailboxIds/inbox": null }),
		json!({ "mailboxIds/Work~": true, "mailboxIds/inbox": null }),
		json!({ "keywords/a~b": true }),
	] {
		assert_eq!(
			update(&state, id, patch.clone()),
			Err("invalidPatch"),
			"{patch}"
		);
		assert_eq!(stored(dir.path(), "INBOX"), [["$flagged"]], "{patch}");
		assert!(stored(dir.path(), "Work~2").is_empty(), "{patch}");
	}
}

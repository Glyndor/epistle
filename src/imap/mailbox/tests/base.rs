use super::*;
use crate::storage::MessageCrypto;

pub(super) fn deliver(dir: &Path, account: &str, body: &[u8]) -> Uuid {
	let new_dir = dir.join("accounts").join(account).join("new");
	std::fs::create_dir_all(&new_dir).expect("create dirs");
	let id = Uuid::now_v7();
	std::fs::write(new_dir.join(format!("{id}.eml")), body).expect("write");
	id
}

#[test]
fn empty_or_missing_inbox_is_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert!(snapshot.is_empty());
	// UIDVALIDITY is always a nonzero value (RFC 3501).
	assert!(snapshot.uid_validity() > 0);
	assert_eq!(snapshot.uid_next(), 1);
}

#[test]
fn uid_validity_is_stable_across_sessions() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"first\r\n");
	let first =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	let validity = first.uid_validity();
	assert!(validity > 0);
	// Re-opening yields the same value.
	let again =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(again.uid_validity(), validity);
	// Delivering more mail does not change it (the old derived value did).
	deliver(dir.path(), "alice", b"second\r\n");
	let grown =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(grown.uid_validity(), validity);
}

#[test]
fn messages_are_ordered_and_readable() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"first\r\n");
	deliver(dir.path(), "alice", b"second\r\n");

	let snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(snapshot.len(), 2);

	let first = snapshot.by_sequence(1).expect("seq 1");
	let second = snapshot.by_sequence(2).expect("seq 2");
	assert_eq!(first.uid, 1);
	assert_eq!(second.uid, 2);
	assert_eq!(snapshot.read(first).expect("read"), b"first\r\n");
	assert_eq!(snapshot.read(second).expect("read"), b"second\r\n");
	assert_eq!(first.size, 7);
	assert_eq!(snapshot.sequence_of_uid(2), Some(2));
	assert_eq!(snapshot.sequence_of_uid(99), None);
	assert!(snapshot.by_sequence(3).is_none());
	assert!(snapshot.by_sequence(0).is_none());
}

#[test]
fn flags_roundtrip_and_expunge() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	deliver(dir.path(), "alice", b"two\r\n");
	deliver(dir.path(), "alice", b"three\r\n");

	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot
		.store_flags(1, vec![Flag::Seen, Flag::Deleted])
		.expect("store");
	snapshot.store_flags(3, vec![Flag::Deleted]).expect("store");

	// A fresh snapshot reads the persisted flags.
	let reloaded =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(
		reloaded.by_sequence(1).expect("seq 1").flags,
		vec![Flag::Seen, Flag::Deleted]
	);
	assert!(reloaded.by_sequence(2).expect("seq 2").flags.is_empty());

	let expunged = snapshot.expunge().expect("expunge");
	// Both deletions report sequence numbers valid at emission time:
	// removing seq 1 renumbers old seq 3 to 2.
	assert_eq!(expunged, vec![1, 2]);
	assert_eq!(snapshot.len(), 1);
	assert_eq!(
		snapshot
			.read(snapshot.by_sequence(1).expect("seq 1"))
			.expect("read"),
		b"two\r\n"
	);

	// Files are gone on disk too.
	let after =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(after.len(), 1);
}

#[test]
fn expunge_logs_vanished_uids() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	deliver(dir.path(), "alice", b"two\r\n");
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot.store_flags(1, vec![Flag::Deleted]).expect("store");
	let base = snapshot.highest_modseq();
	snapshot.expunge().expect("expunge");

	let account_dir = dir.path().join("accounts").join("alice").join("new");
	// UID 1 vanished after the pre-expunge modseq; nothing vanished "in the future".
	assert_eq!(
		super::super::super::vanished::since(dir.path(), &account_dir, base),
		vec![1]
	);
	assert!(super::super::super::vanished::since(dir.path(), &account_dir, u64::MAX).is_empty());
}

#[test]
fn uids_are_persistent_and_survive_expunge() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	deliver(dir.path(), "alice", b"two\r\n");
	deliver(dir.path(), "alice", b"three\r\n");

	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(snapshot.uid_next(), 4);
	// Delete the first message and expunge it.
	snapshot.store_flags(1, vec![Flag::Deleted]).expect("store");
	snapshot.expunge().expect("expunge");

	// The survivors keep their original UIDs (2, 3) — not renumbered to 1, 2.
	let reopened =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	let uids: Vec<u32> = reopened.messages().map(|m| m.uid).collect();
	assert_eq!(uids, vec![2, 3]);
	// uid_next never goes backwards even though a UID was freed.
	assert_eq!(reopened.uid_next(), 4);
	// A newly delivered message takes UID 4, never reusing 1.
	deliver(dir.path(), "alice", b"four\r\n");
	let grown =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(grown.messages().last().expect("last").uid, 4);
	assert_eq!(grown.uid_next(), 5);
}

#[test]
fn store_flags_rejects_bad_sequence() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert!(snapshot.store_flags(0, vec![]).is_err());
	assert!(snapshot.store_flags(2, vec![]).is_err());
}

#[test]
fn flag_tokens_parse_and_render() {
	assert_eq!(Flag::parse("\\Seen"), Some(Flag::Seen));
	assert_eq!(Flag::parse("\\DELETED"), Some(Flag::Deleted));
	assert_eq!(Flag::parse("\\Recent"), None);
	assert_eq!(
		render_flags(&[Flag::Seen, Flag::Flagged]),
		"(\\Seen \\Flagged)"
	);
	assert_eq!(render_flags(&[]), "()");
}

#[test]
fn parses_a_keyword_atom() {
	// A non-backslash atom without atom-specials parses as a Keyword.
	let flag = Flag::parse("$Junk").expect("$Junk is a valid keyword");
	assert!(matches!(flag, Flag::Keyword(_)));
	assert_eq!(flag.as_str(), "$Junk");
}

#[test]
fn refuses_a_backslash_or_a_space_in_a_keyword() {
	// A backslash-prefixed atom is the system-flag namespace, not a keyword.
	assert!(Flag::parse("\\Recent").is_none());
	// Atom-specials (space, parens, %, *, ", ], {, \) are rejected by the
	// RFC 9051 atom grammar.
	assert!(Flag::parse("hello world").is_none());
	assert!(Flag::parse("(group)").is_none());
	assert!(Flag::parse("a%b").is_none());
	assert!(Flag::parse("a*b").is_none());
	assert!(Flag::parse("a\"b").is_none());
	assert!(Flag::parse("a]b").is_none());
	assert!(Flag::parse("a{b").is_none());
}

#[test]
fn keywords_compare_case_insensitively() {
	let set = vec![Flag::parse("$Junk").expect("$Junk parses")];
	let upper = Flag::parse("$JUNK").expect("uppercase $JUNK parses");
	let lower = Flag::parse("$junk").expect("lowercase $junk parses");
	// The same key (lowercased) matches regardless of the source case.
	assert!(crate::imap::mailbox::flag_set_contains(&set, &upper));
	assert!(crate::imap::mailbox::flag_set_contains(&set, &lower));
	// A different keyword does not match.
	let other = Flag::parse("$Forwarded").expect("$Forwarded parses");
	assert!(!crate::imap::mailbox::flag_set_contains(&set, &other));
}

#[test]
fn system_flags_still_serialise_as_before() {
	// Sidecars written by the old code used the canonical lowercased wire
	// token; the new format must still decode those.
	let old_format = br#"["seen","deleted"]"#;
	let flags: Vec<Flag> = serde_json::from_slice(old_format).expect("decode old sidecar");
	assert_eq!(
		flags,
		vec![Flag::Seen, Flag::Deleted],
		"old sidecar must still load"
	);
}

#[test]
fn a_sidecar_with_keywords_round_trips() {
	let original = vec![
		Flag::Seen,
		Flag::parse("$Junk").expect("$Junk parses"),
		Flag::Draft,
	];
	let bytes = serde_json::to_vec(&original).expect("encode");
	let decoded: Vec<Flag> = serde_json::from_slice(&bytes).expect("decode");
	assert_eq!(decoded, original);
	// The wire form keeps the raw keyword case the caller supplied.
	let as_text = std::str::from_utf8(&bytes).expect("utf8");
	assert!(as_text.contains("$Junk"), "{as_text}");
	// System flags stay as bare strings; keywords become the
	// self-describing object form so the two never collide.
	assert!(as_text.contains("\"seen\""), "{as_text}");
	assert!(as_text.contains("\"name\""), "{as_text}");
}

#[test]
fn name_validation() {
	assert!(valid_name("Sent"));
	assert!(valid_name("My Folder.2024"));
	assert!(!valid_name("INBOX"));
	assert!(!valid_name("inbox"));
	assert!(!valid_name("../up"));
	assert!(valid_name("a/b"));
	assert!(!valid_name("a//b"));
	assert!(!valid_name(".hidden"));
	assert!(!valid_name(""));
	assert!(!valid_name("trailing "));
}

#[test]
fn create_list_rename_delete_roundtrip() {
	let dir = tempfile::tempdir().expect("tempdir");
	create(dir.path(), "alice", "Sent").expect("create");
	assert!(exists(dir.path(), "alice", "Sent"));
	assert!(create(dir.path(), "alice", "Sent").is_err());

	append(
		dir.path(),
		"alice",
		"Sent",
		&[Flag::Seen],
		b"sent\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let snapshot =
		Snapshot::open(dir.path(), "alice", "Sent", &MessageCrypto::disabled()).expect("open");
	assert_eq!(snapshot.len(), 1);
	assert_eq!(
		snapshot.by_sequence(1).expect("seq").flags,
		vec![Flag::Seen]
	);

	assert_eq!(list(dir.path(), "alice"), vec!["INBOX", "Sent"]);

	rename(dir.path(), "alice", "Sent", "Outbox").expect("rename");
	assert!(!exists(dir.path(), "alice", "Sent"));
	assert!(exists(dir.path(), "alice", "Outbox"));

	delete(dir.path(), "alice", "Outbox", 0).expect("delete");
	assert!(!exists(dir.path(), "alice", "Outbox"));
	assert!(delete(dir.path(), "alice", "Outbox", 0).is_err());
}

#[test]
fn inbox_is_protected() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(create(dir.path(), "alice", "INBOX").is_err());
	assert!(delete(dir.path(), "alice", "INBOX", 0).is_err());
	assert!(rename(dir.path(), "alice", "INBOX", "X").is_err());
	assert!(exists(dir.path(), "alice", "INBOX"));
}

#[test]
fn ignores_foreign_files() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"mail\r\n");
	std::fs::write(dir.path().join("accounts/alice/new/notes.txt"), b"not mail").expect("write");
	let snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(snapshot.len(), 1);
}

#[test]
fn flags_equal_is_order_and_duplicate_independent() {
	assert!(super::super::super::flags::flags_equal(&[], &[]));
	assert!(super::super::super::flags::flags_equal(
		&[Flag::Seen, Flag::Flagged],
		&[Flag::Flagged, Flag::Seen],
	));
	// Duplicates collapse to a set.
	assert!(super::super::super::flags::flags_equal(
		&[Flag::Seen],
		&[Flag::Seen, Flag::Seen]
	));
	assert!(!super::super::super::flags::flags_equal(
		&[Flag::Seen],
		&[Flag::Seen, Flag::Deleted]
	));
	assert!(!super::super::super::flags::flags_equal(
		&[Flag::Seen],
		&[Flag::Deleted]
	));
}

#[test]
fn store_flags_noop_skips_disk_write_and_modseq() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");

	// A real change writes the sidecar and advances the mod-sequence.
	snapshot.store_flags(1, vec![Flag::Seen]).expect("store");
	let modseq_after_change = snapshot.by_sequence(1).expect("message").modseq;
	let account_dir = dir.path().join("accounts").join("alice").join("new");
	let id = snapshot.by_sequence(1).expect("message").id();
	let sidecar = account_dir.join(format!("{id}.flags"));
	let mtime_before = std::fs::metadata(&sidecar)
		.expect("sidecar")
		.modified()
		.ok();

	// Re-storing the same set (different order) is a no-op: no modseq bump and
	// the sidecar is not rewritten.
	let result = snapshot
		.store_flags(1, vec![Flag::Seen])
		.expect("noop store");
	assert_eq!(result, &[Flag::Seen]);
	assert_eq!(
		snapshot.by_sequence(1).expect("message").modseq,
		modseq_after_change
	);
	let mtime_after = std::fs::metadata(&sidecar)
		.expect("sidecar")
		.modified()
		.ok();
	assert_eq!(
		mtime_before, mtime_after,
		"no-op STORE must not rewrite the sidecar"
	);

	// A genuine change still advances the mod-sequence.
	snapshot
		.store_flags(1, vec![Flag::Seen, Flag::Flagged])
		.expect("store");
	assert!(snapshot.by_sequence(1).expect("message").modseq > modseq_after_change);
}

#[test]
fn a_mailbox_name_may_hold_the_hierarchy_delimiter_between_levels() {
	// `/` is the delimiter LIST reports, and LIST computes `\HasChildren`
	// from the names that exist, so a hierarchical name is a real child.
	assert!(valid_name("parent/child"));
	assert!(!valid_name("/leading"));
	assert!(!valid_name("trailing/"));
	assert!(valid_name("Archive 2026"));
}

#[test]
fn an_account_that_is_a_link_to_another_account_or_outside_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "bob", b"for bob\r\n");
	let outside = tempfile::tempdir().expect("outside");
	let accounts = dir.path().join("accounts");
	std::os::unix::fs::symlink(accounts.join("bob"), accounts.join("alice")).expect("link");
	std::os::unix::fs::symlink(outside.path(), accounts.join("carol")).expect("link");
	for account in ["alice", "carol"] {
		let opened = Snapshot::open(dir.path(), account, "INBOX", &MessageCrypto::disabled());
		assert!(opened.is_err(), "a linked account must be refused");
	}
}

#[test]
fn an_empty_inbox_opens_under_a_data_dir_that_does_not_exist_yet() {
	let dir = tempfile::tempdir().expect("tempdir");
	let absent = dir.path().join("not-created");
	let snapshot = Snapshot::open(&absent, "alice", "INBOX", &MessageCrypto::disabled())
		.expect("an account with no mail yet has an empty INBOX");
	assert!(snapshot.is_empty());
	assert!(!absent.exists(), "opening must not create anything");
}

#[test]
fn a_message_delivered_to_the_inbox_is_held() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(!holds_messages(dir.path(), "alice", "INBOX").expect("holds"));
	deliver(dir.path(), "alice", b"Subject: x\r\n\r\nbody\r\n");
	assert!(holds_messages(dir.path(), "alice", "INBOX").expect("holds"));
	assert!(holds_messages(dir.path(), "alice", "inbox").expect("holds"));
}

#[test]
fn an_encrypted_message_is_found_by_its_message_id_only_with_its_key() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = crate::test_support::fixtures::bytes::<32>();
	let crypto = MessageCrypto::for_test(&key);
	let body = b"Message-ID: <a@x>\r\nSubject: s\r\n\r\nbody\r\n";
	append(dir.path(), "alice", "INBOX", &[], body, &crypto).expect("append");
	let other = MessageCrypto::for_test(&[9u8; 32]);
	let lookup = |crypto: &MessageCrypto| {
		lookup_message_id_in_mailbox(dir.path(), "alice", "INBOX", "<a@x>", crypto).expect("lookup")
	};
	assert!(
		lookup(&crypto).is_some(),
		"the message is found with its key"
	);
	assert_eq!(lookup(&other), None, "a wrong key opens nothing");
	assert_eq!(lookup(&MessageCrypto::disabled()), None);
}

#[cfg(unix)]
#[test]
fn an_unreadable_folders_directory_is_listed_as_an_error_and_a_missing_one_is_not() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let missing = list_checked(dir.path(), "alice");
	assert_eq!(missing.names, vec!["INBOX".to_string()]);
	assert!(
		missing.error.is_none(),
		"a missing folders directory is no error"
	);
	let folders = dir.path().join("accounts").join("alice").join("folders");
	std::fs::create_dir_all(&folders).expect("folders");
	std::fs::set_permissions(&folders, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	if std::fs::read_dir(&folders).is_ok() {
		// Running as root: the mode does not refuse the read.
		std::fs::set_permissions(&folders, std::fs::Permissions::from_mode(0o755))
			.expect("restore");
		return;
	}
	let listing = list_checked(dir.path(), "alice");
	std::fs::set_permissions(&folders, std::fs::Permissions::from_mode(0o755)).expect("restore");
	assert_eq!(listing.names, vec!["INBOX".to_string()]);
	assert!(listing.links.is_empty());
	assert_eq!(
		listing.error.map(|error| error.kind()),
		Some(std::io::ErrorKind::PermissionDenied)
	);
}

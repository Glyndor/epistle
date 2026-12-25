use super::*;

#[test]
fn set_get_roundtrip_and_delete() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice").join("new")).unwrap();
	set(
		dir.path(),
		"alice",
		"INBOX",
		"/private/comment",
		Some("hi there"),
	)
	.expect("set");
	assert_eq!(
		get(dir.path(), "alice", "INBOX", "/private/comment").as_deref(),
		Some("hi there")
	);
	set(dir.path(), "alice", "INBOX", "/private/comment", None).expect("del");
	assert_eq!(get(dir.path(), "alice", "INBOX", "/private/comment"), None);
}

#[test]
fn server_level_annotations() {
	let dir = tempfile::tempdir().expect("tempdir");
	set(dir.path(), "alice", "", "/shared/vendor/x", Some("v")).expect("set");
	assert_eq!(
		get(dir.path(), "alice", "", "/shared/vendor/x").as_deref(),
		Some("v")
	);
}

#[test]
fn values_with_arbitrary_bytes_roundtrip() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice").join("new")).unwrap();
	let value = "line1\nline2 with spaces";
	set(dir.path(), "alice", "INBOX", "/private/x", Some(value)).expect("set");
	assert_eq!(
		get(dir.path(), "alice", "INBOX", "/private/x").as_deref(),
		Some(value)
	);
}

#[test]
fn valid_entry_rules() {
	assert!(valid_entry("/private/comment"));
	assert!(valid_entry("/shared/vendor/a"));
	assert!(!valid_entry("private/comment"));
	assert!(!valid_entry("/bad//entry"));
	assert!(!valid_entry("/has/*/star"));
	assert!(!valid_entry("/"));
}

/// The annotations of the server level belong to the account that wrote them:
/// one account cannot write what another reads, or overwrite it.
#[test]
fn server_annotations_of_two_accounts_are_apart() {
	let dir = tempfile::tempdir().expect("tempdir");
	for account in ["alice", "bob"] {
		std::fs::create_dir_all(dir.path().join("accounts").join(account).join("new")).unwrap();
	}
	set(
		dir.path(),
		"alice",
		"",
		"/shared/comment",
		Some("from alice"),
	)
	.expect("set alice");
	assert_eq!(
		get(dir.path(), "alice", "", "/shared/comment").as_deref(),
		Some("from alice")
	);
	assert_eq!(
		get(dir.path(), "bob", "", "/shared/comment"),
		None,
		"bob does not see alice's"
	);
	set(dir.path(), "bob", "", "/shared/comment", Some("from bob")).expect("set bob");
	assert_eq!(
		get(dir.path(), "alice", "", "/shared/comment").as_deref(),
		Some("from alice")
	);
	assert!(
		!dir.path().join(".metadata-server").exists(),
		"no file shared in the data directory"
	);
}

/// Two writers at the same moment do not lose each other's entry.
#[test]
fn concurrent_sets_keep_every_entry() {
	use std::sync::{Arc, Barrier};
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice").join("new")).unwrap();
	let start = Arc::new(Barrier::new(8));
	let handles: Vec<_> = (0..8)
		.map(|n| {
			let (path, start) = (dir.path().to_path_buf(), start.clone());
			std::thread::spawn(move || {
				start.wait();
				set(&path, "alice", "", &format!("/private/e{n}"), Some("v")).expect("set");
			})
		})
		.collect();
	for handle in handles {
		handle.join().expect("writer");
	}
	for n in 0..8 {
		assert_eq!(
			get(dir.path(), "alice", "", &format!("/private/e{n}")).as_deref(),
			Some("v"),
			"e{n} lost"
		);
	}
}

/// An account with an inbox and `folders` more mailboxes.
fn account(folders: usize) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/alice/new")).expect("dirs");
	for i in 0..folders {
		crate::imap::mailbox::create(dir.path(), "alice", &format!("f{i}")).expect("create");
	}
	dir
}

fn put(dir: &tempfile::TempDir, mailbox: &str, entry: &str, octets: usize) -> Result<(), SetError> {
	let value = "x".repeat(octets);
	set(dir.path(), "alice", mailbox, entry, Some(&value))
}

/// The octets the store of `mailbox` takes on disk.
fn store_bytes(dir: &tempfile::TempDir, mailbox: &str) -> u64 {
	let path = store_path(dir.path(), "alice", mailbox).expect("the store of the mailbox");
	std::fs::metadata(path).expect("the store file").len()
}

/// The octets one entry of ten characters takes: its name, the base64 of its
/// value, and the space and the newline that follow it.
fn entry_octets(value: usize) -> u64 {
	("/private/a".len() + value.div_ceil(3) * 4 + 2) as u64
}

/// The largest value that lands an entry of ten characters on `room` octets
/// exactly.
fn value_for(room: u64) -> usize {
	(3 * ((room - 12) / 4)) as usize
}

/// Fill the store of `mailbox` until it holds exactly `octets` octets: the
/// first entries take the largest value the bound of a value allows, the last
/// one is cut to land on the bound.
fn fill_store(dir: &tempfile::TempDir, mailbox: &str, octets: u64) {
	let mut held = 0;
	for name in ["/private/a", "/private/b", "/private/c"] {
		if held == octets {
			break;
		}
		let room = octets - held;
		let value = if room >= entry_octets(MAX_VALUE_OCTETS) {
			MAX_VALUE_OCTETS
		} else {
			value_for(room)
		};
		put(dir, mailbox, name, value).expect("set");
		held += entry_octets(value);
	}
	assert_eq!(held, octets);
}

#[test]
fn a_value_is_bounded() {
	let dir = account(0);
	put(&dir, "INBOX", "/private/a", MAX_VALUE_OCTETS).expect("at the bound");
	assert!(matches!(
		put(&dir, "INBOX", "/private/b", MAX_VALUE_OCTETS + 1),
		Err(SetError::ValueTooLarge)
	));
	assert_eq!(get(dir.path(), "alice", "INBOX", "/private/b"), None);
}

#[test]
fn the_entries_of_a_mailbox_are_bounded() {
	let dir = account(0);
	for i in 0..MAX_ENTRIES_PER_STORE {
		put(&dir, "INBOX", &format!("/private/e{i}"), 1).expect("set");
	}
	assert!(matches!(
		put(&dir, "INBOX", "/private/more", 1),
		Err(SetError::TooMany)
	));
	put(&dir, "INBOX", "/private/e0", 2).expect("replacing adds no entry");
}

/// A store at the bound of its entries refuses the next one, and no store of
/// the account changes.
#[test]
fn the_next_entry_of_a_full_store_is_refused_and_no_store_changes() {
	let dir = account(1);
	for i in 0..MAX_ENTRIES_PER_STORE {
		put(&dir, "INBOX", &format!("/private/e{i}"), 1).expect("fill the inbox");
	}
	put(&dir, "f0", "/private/one", 1).expect("an entry elsewhere");
	let inbox = store_bytes(&dir, "INBOX");
	let other = store_bytes(&dir, "f0");
	assert!(matches!(
		put(&dir, "INBOX", "/private/more", 1),
		Err(SetError::TooMany)
	));
	assert_eq!(store_bytes(&dir, "INBOX"), inbox, "the inbox changed");
	assert_eq!(store_bytes(&dir, "f0"), other, "the other mailbox changed");
	assert_eq!(
		get_all(dir.path(), "alice", "INBOX").len(),
		MAX_ENTRIES_PER_STORE
	);
	assert_eq!(get_all(dir.path(), "alice", "f0").len(), 1);
}

/// A store at the bound of its entries still takes a new value for an entry
/// it already has: the count does not grow.
#[test]
fn a_store_at_its_limit_still_takes_a_new_value_for_an_entry_it_has() {
	let dir = account(0);
	for i in 0..MAX_ENTRIES_PER_STORE {
		put(&dir, "INBOX", &format!("/private/e{i}"), 1).expect("fill the inbox");
	}
	let before = store_bytes(&dir, "INBOX");
	put(&dir, "INBOX", "/private/e0", 4).expect("a new value");
	assert_eq!(
		get_all(dir.path(), "alice", "INBOX").len(),
		MAX_ENTRIES_PER_STORE
	);
	assert_eq!(
		get(dir.path(), "alice", "INBOX", "/private/e0").as_deref(),
		Some("xxxx")
	);
	assert!(store_bytes(&dir, "INBOX") > before);
}

/// An account at the bound of its octets refuses one byte more, and keeps
/// the octets it had.
#[test]
fn an_account_at_the_octet_bound_refuses_one_byte_more_and_keeps_its_bytes() {
	let dir = account(16);
	// Fifteen stores at the bound of a store: the inbox and fourteen
	// folders, then two more at half of it. The account holds exactly the
	// bound of an account.
	fill_store(&dir, "INBOX", MAX_STORE_OCTETS);
	for i in 0..14 {
		fill_store(&dir, &format!("f{i}"), MAX_STORE_OCTETS);
	}
	for i in 14..16 {
		fill_store(&dir, &format!("f{i}"), MAX_STORE_OCTETS / 2);
	}
	assert_eq!(other_stores(dir.path(), "alice", ""), MAX_ACCOUNT_OCTETS);
	// One byte more of value: the store that is written is well under the
	// bound of a store, so it is the bound of the account that refuses.
	let value = value_for(MAX_STORE_OCTETS / 2 - entry_octets(MAX_VALUE_OCTETS));
	assert!(matches!(
		put(&dir, "f15", "/private/b", value + 1),
		Err(SetError::TooMany)
	));
	assert_eq!(store_bytes(&dir, "f15"), MAX_STORE_OCTETS / 2);
	let kept = "x".repeat(value);
	assert_eq!(
		get(dir.path(), "alice", "f15", "/private/b").as_deref(),
		Some(kept.as_str())
	);
}

/// A store above the bound of its entries still gives an entry up.
#[test]
fn a_deletion_works_above_the_entry_limit() {
	let dir = account(0);
	let entries: Vec<(String, String)> = (0..MAX_ENTRIES_PER_STORE + 1)
		.map(|i| (format!("/private/e{i}"), "x".to_string()))
		.collect();
	write(dir.path(), "alice", "INBOX", &entries).expect("write");
	let before = store_bytes(&dir, "INBOX");
	set(dir.path(), "alice", "INBOX", "/private/e0", None).expect("removed");
	assert_eq!(
		get_all(dir.path(), "alice", "INBOX").len(),
		MAX_ENTRIES_PER_STORE
	);
	assert_eq!(get(dir.path(), "alice", "INBOX", "/private/e0"), None);
	assert!(store_bytes(&dir, "INBOX") < before);
}

#[test]
fn the_octets_of_a_mailbox_and_of_an_account_are_bounded() {
	let dir = account(30);
	let fill = |mailbox: &str| {
		(0..4)
			.map(|i| put(&dir, mailbox, &format!("/private/v{i}"), MAX_VALUE_OCTETS))
			.collect::<Vec<_>>()
	};
	// Two values fit in one store, a third does not.
	let first = fill("INBOX");
	assert!(first[0].is_ok() && first[1].is_ok(), "{first:?}");
	assert!(matches!(first[2], Err(SetError::TooMany)), "{first:?}");
	// The stores together stop at the bound of the account.
	let refused = (0..30).find(|i| fill(&format!("f{i}"))[0].is_err());
	assert!(refused.is_some(), "the account was never full");
	let total: u64 = other_stores(dir.path(), "alice", "absent");
	assert!(total <= MAX_ACCOUNT_OCTETS, "{total}");
}

#[test]
fn a_store_already_over_the_bound_is_read_and_reduced() {
	let dir = account(0);
	let entries: Vec<(String, String)> = (0..MAX_ENTRIES_PER_STORE + 20)
		.map(|i| (format!("/private/e{i}"), "x".repeat(1000)))
		.collect();
	write(dir.path(), "alice", "INBOX", &entries).expect("write");
	assert!(get(dir.path(), "alice", "INBOX", "/private/e0").is_some());
	assert!(matches!(
		put(&dir, "INBOX", "/private/more", 1),
		Err(SetError::TooMany)
	));
	put(&dir, "INBOX", "/private/e0", 1).expect("smaller");
	set(dir.path(), "alice", "INBOX", "/private/e1", None).expect("removed");
}

#[test]
fn a_refused_item_stores_none_of_its_command() {
	let dir = account(0);
	let items = [
		("/private/a".to_string(), Some("1".to_string())),
		(
			"/private/b".to_string(),
			Some("x".repeat(MAX_VALUE_OCTETS + 1)),
		),
	];
	assert!(set_all(dir.path(), "alice", "INBOX", &items).is_err());
	assert_eq!(get(dir.path(), "alice", "INBOX", "/private/a"), None);
}

#[test]
fn too_many_entries_rejects_the_whole_set_all_command() {
	let dir = account(0);
	for i in 0..MAX_ENTRIES_PER_STORE {
		put(&dir, "INBOX", &format!("/private/e{i}"), 1).expect("fill store");
	}
	let before = get_all(dir.path(), "alice", "INBOX");
	let items = [
		("/private/x1".to_string(), Some("1".to_string())),
		("/private/x2".to_string(), Some("2".to_string())),
	];
	assert!(matches!(
		set_all(dir.path(), "alice", "INBOX", &items),
		Err(SetError::TooMany)
	));
	assert_eq!(get_all(dir.path(), "alice", "INBOX"), before);
	assert_eq!(before.len(), MAX_ENTRIES_PER_STORE);
	assert_eq!(get(dir.path(), "alice", "INBOX", "/private/x1"), None);
	assert_eq!(get(dir.path(), "alice", "INBOX", "/private/x2"), None);
}

#[test]
fn other_stores_counts_server_and_mailbox_files_except_the_target() {
	let dir = account(0);
	put(&dir, "", "/private/a", MAX_VALUE_OCTETS).expect("server entry a");
	put(&dir, "", "/private/b", MAX_VALUE_OCTETS).expect("server entry b");
	put(&dir, "INBOX", "/private/a", MAX_VALUE_OCTETS).expect("inbox entry");
	assert_eq!(other_stores(dir.path(), "alice", "INBOX"), 43_720);
	assert_eq!(other_stores(dir.path(), "alice", ""), 21_860);
}

#[test]
fn repeated_entries_in_set_all_keep_only_the_last_value() {
	let dir = account(0);
	let items = [
		("/private/a".to_string(), Some("1".to_string())),
		("/private/a".to_string(), Some("2".to_string())),
	];
	set_all(dir.path(), "alice", "INBOX", &items).expect("set repeated entry");
	assert_eq!(get_all(dir.path(), "alice", "INBOX").len(), 1);
	assert_eq!(
		get(dir.path(), "alice", "INBOX", "/private/a").as_deref(),
		Some("2")
	);
}

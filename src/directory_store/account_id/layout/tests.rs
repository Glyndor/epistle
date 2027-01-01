//! The move of the account folders under their identifier, and the way back.

use std::path::{Path, PathBuf};

mod aside_sync;

use super::*;
use crate::util::path_component::{CONTAINER_MARK, account_folders, unlink_account};

/// A canonical data directory in the published layout, with one message in the
/// inbox of each of `names`.
fn published(names: &[&str]) -> (tempfile::TempDir, PathBuf) {
	let guard = tempfile::tempdir().expect("tempdir");
	let data = guard.path().canonicalize().expect("canonical");
	for name in names {
		put(&data.join("accounts").join(name), name);
	}
	(guard, data)
}

/// Put the message `text` in the inbox under the account folder `folder`.
fn put(folder: &Path, text: &str) {
	let inbox = folder.join("new");
	std::fs::create_dir_all(&inbox).expect("inbox");
	std::fs::write(inbox.join(format!("{text}.eml")), text).expect("message");
}

/// The text of the message `text` as the account `name` reads it.
fn read(data: &Path, name: &str, text: &str) -> Option<String> {
	let root = AccountName::new(name).expect("name").root(data).ok()?;
	std::fs::read_to_string(root.as_path().join("new").join(format!("{text}.eml"))).ok()
}

fn holder(name: &str) -> (String, AccountId) {
	(name.to_string(), AccountId::new())
}

fn folder_of(data: &Path, id: AccountId) -> PathBuf {
	data.join("accounts").join(BY_ID).join(id.to_string())
}

#[test]
fn a_published_folder_moves_and_is_read_through_its_name() {
	let (_guard, data) = published(&["alice"]);
	let alice = holder("alice");
	assert_eq!(adopt(&data, std::slice::from_ref(&alice)).expect("move"), 1);
	let at = data.join("accounts/alice");
	assert_eq!(linked_id(&at), Some(alice.1.to_string()));
	let root = AccountName::new("alice")
		.expect("name")
		.root(&data)
		.expect("root");
	assert_eq!(root.as_path(), folder_of(&data, alice.1));
	assert_eq!(root.name(), "alice");
	assert_eq!(read(&data, "alice", "alice").as_deref(), Some("alice"));
	// A release that joins the name by hand still finds the mail.
	assert!(at.join("new/alice.eml").is_file());
	let listed = account_folders(&data, &data.join("accounts")).expect("folders");
	assert_eq!(
		listed,
		vec![("alice".to_string(), folder_of(&data, alice.1))]
	);
	assert_eq!(adopt(&data, &[alice]).expect("again"), 0);
}

#[test]
fn a_move_stopped_at_any_step_is_finished_by_the_next_start() {
	let (_guard, data) = published(&["recorded", "unlinked", "written"]);
	let accounts = [holder("recorded"), holder("unlinked"), holder("written")];
	let root = data.join("accounts");
	assert!(prepare_container(&root).expect("container"));
	// Stopped after the record.
	write_record(&root.join("recorded"), "recorded").expect("record");
	// Stopped after the rename.
	for (name, id) in &accounts[1..] {
		write_record(&root.join(name), name).expect("record");
		std::fs::rename(root.join(name), folder_of(&data, *id)).expect("rename");
	}
	// Something wrote into the name while its link was missing.
	let later = uuid::Uuid::now_v7().to_string();
	put(&root.join("written"), &later);

	assert_eq!(adopt(&data, &accounts).expect("move"), 1);
	for (name, id) in &accounts {
		assert_eq!(linked_id(&root.join(name)), Some(id.to_string()), "{name}");
		assert_eq!(read(&data, name, name).as_deref(), Some(name.as_str()));
	}
	assert_eq!(read(&data, "written", &later), Some(later.clone()));
}

#[cfg(target_os = "linux")]
#[test]
fn accounts_that_differ_in_case_move_to_folders_of_their_own() {
	let (_guard, data) = published(&["Alice", "alice"]);
	let accounts = [holder("Alice"), holder("alice")];
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	assert_eq!(read(&data, "Alice", "Alice").as_deref(), Some("Alice"));
	assert_eq!(read(&data, "alice", "alice").as_deref(), Some("alice"));
	assert_eq!(read(&data, "alice", "Alice"), None);
}

#[test]
fn going_back_puts_every_folder_under_its_name_and_can_be_run_again() {
	let (_guard, data) = published(&[]);
	// The way back links by the identifiers the data directory records.
	let store = crate::directory_store::AccountStore::open(
		&data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	for name in ["alice", "bob"] {
		store
			.add(crate::directory_store::DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: "$argon2id$placeholder".to_string(),
				..crate::directory_store::DynamicAccount::default()
			})
			.expect("add");
		put(&data.join("accounts").join(name), name);
	}
	let accounts = store.accounts_with_ids();
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	let root = data.join("accounts");
	// A way back that stopped between taking the link away and the rename.
	std::fs::remove_file(root.join("bob")).expect("unlink");

	assert_eq!(give_back(&data).expect("back"), 2);
	for name in ["alice", "bob"] {
		let at = root.join(name);
		assert!(std::fs::symlink_metadata(&at).expect("folder").is_dir());
		assert!(at.join("new").join(format!("{name}.eml")).is_file());
		assert!(!at.join(NAME_RECORD).exists());
	}
	assert!(!root.join(BY_ID).exists());
	assert_eq!(give_back(&data).expect("again"), 0);
}

#[test]
fn an_account_called_by_id_keeps_every_folder_where_it_is() {
	let (_guard, data) = published(&[BY_ID, "alice"]);
	let accounts = [holder(BY_ID), holder("alice")];
	assert_eq!(adopt(&data, &accounts).expect("move"), 0);
	// Data under the name without a live account is left alone too.
	assert_eq!(adopt(&data, &accounts[1..]).expect("move"), 0);
	assert_eq!(read(&data, BY_ID, BY_ID).as_deref(), Some(BY_ID));
	assert_eq!(read(&data, "alice", "alice").as_deref(), Some("alice"));
}

#[test]
fn an_account_called_by_id_with_no_mail_keeps_every_folder_where_it_is() {
	for folder in [true, false] {
		let (_guard, data) = published(&["alice"]);
		let container = data.join("accounts").join(BY_ID);
		if folder {
			std::fs::create_dir(&container).expect("its empty folder");
		}
		let accounts = [holder(BY_ID), holder("alice")];

		assert_eq!(adopt(&data, &accounts).expect("move"), 0);

		assert_eq!(container.is_dir(), folder, "the container was made");
		assert!(!container.join(CONTAINER_MARK).exists(), "taken as it");
		assert!(!data.join("accounts/alice").is_symlink(), "moved");
	}
}

#[test]
fn an_account_called_by_id_in_another_case_moves_like_the_others() {
	let (_guard, data) = published(&["By-Id", "alice"]);
	let accounts = [holder("By-Id"), holder("alice")];
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	assert_eq!(read(&data, "By-Id", "By-Id").as_deref(), Some("By-Id"));
	assert_eq!(read(&data, "alice", "alice").as_deref(), Some("alice"));
}

#[test]
fn the_directory_of_the_folders_is_not_an_account() {
	let (_guard, data) = published(&["alice"]);
	assert_eq!(adopt(&data, &[holder("alice")]).expect("move"), 1);
	assert!(AccountName::new(BY_ID).expect("name").root(&data).is_err());
	assert_eq!(
		crate::directory_store::trace::orphans(&data, |_| false).expect("orphans"),
		vec!["alice".to_string()]
	);
}

#[test]
fn a_name_used_again_after_a_removal_gets_a_folder_of_its_own() {
	let (_guard, data) = published(&["alice"]);
	let former = holder("alice");
	assert_eq!(
		adopt(&data, std::slice::from_ref(&former)).expect("move"),
		1
	);
	std::fs::remove_dir_all(folder_of(&data, former.1).join("new")).expect("mail");
	std::fs::remove_file(folder_of(&data, former.1).join(NAME_RECORD)).expect("record");
	unlink_account(&data, "alice").expect("unlink");
	assert!(std::fs::symlink_metadata(data.join("accounts/alice")).is_err());

	put(&data.join("accounts/alice"), "second");
	let current = holder("alice");
	assert_eq!(
		adopt(&data, std::slice::from_ref(&current)).expect("move"),
		1
	);
	assert_eq!(read(&data, "alice", "second").as_deref(), Some("second"));
	assert_eq!(read(&data, "alice", "alice"), None);
	assert!(!folder_of(&data, former.1).exists());
}

#[test]
fn relink_keeps_the_identifier_copy_and_sets_the_real_folder_aside() {
	let (_guard, data) = published(&[]);
	let root = data.join("accounts");
	std::fs::create_dir_all(&root).expect("accounts");
	assert!(prepare_container(&root).expect("container"));
	let id = AccountId::new();
	let folder = folder_of(&data, id);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	write_record(&folder, "alice").expect("record");
	std::fs::write(folder.join("new/1.eml"), "by-id").expect("by-id copy");
	// The name was written again while its link was missing.
	std::fs::create_dir_all(root.join("alice/new")).expect("real folder");
	std::fs::write(root.join("alice/new/1.eml"), "real").expect("real copy");

	let accounts = [("alice".to_string(), id)];
	assert_eq!(relink(&data, &accounts).expect("relink"), 1);

	assert_eq!(linked_id(&root.join("alice")), Some(id.to_string()));
	assert_eq!(read(&data, "alice", "1").as_deref(), Some("by-id"));
	let prefix = format!("{id}.aside-");
	let aside: Vec<_> = std::fs::read_dir(root.join(BY_ID))
		.expect("by-id")
		.flatten()
		.filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
		.map(|entry| entry.path())
		.collect();
	assert_eq!(aside.len(), 1);
	assert_eq!(
		std::fs::read_to_string(aside[0].join("new/1.eml")).expect("aside copy"),
		"real"
	);
}

#[test]
fn a_symbolic_link_for_the_container_is_refused() {
	let (_guard, data) = published(&["bob"]);
	let outside = tempfile::tempdir().expect("outside");
	let id = AccountId::new().to_string();
	let folder = outside.path().join(&id);
	put(&folder, "theirs");
	write_record(&folder, "alice").expect("record");
	std::fs::write(outside.path().join(CONTAINER_MARK), "").expect("mark");
	std::os::unix::fs::symlink(outside.path(), data.join("accounts").join(BY_ID)).expect("link");

	assert!(adopt(&data, &[holder("bob")]).is_err(), "adopt walked it");
	assert!(relink(&data, &[]).is_err(), "relink walked it");
	assert!(give_back(&data).is_err(), "rollback walked it");

	assert!(folder.join("new/theirs.eml").is_file());
	assert!(folder.join(NAME_RECORD).is_file());
	assert_eq!(
		std::fs::read_dir(outside.path()).expect("outside").count(),
		2
	);
	assert!(std::fs::symlink_metadata(data.join("accounts/alice")).is_err());
	assert_eq!(read(&data, "bob", "bob").as_deref(), Some("bob"));
}

#[test]
fn a_folder_is_not_moved_over_one_that_already_holds_mail() {
	let (_guard, data) = published(&["alice"]);
	let root = data.join("accounts");
	assert!(prepare_container(&root).expect("container"));
	let id = AccountId::new();
	put(&folder_of(&data, id), "moved");

	assert!(!move_one(&root, "alice", id).expect("move"));

	assert!(root.join("alice/new/alice.eml").is_file());
	assert!(!root.join("alice").join(NAME_RECORD).exists());
	assert!(folder_of(&data, id).join("new/moved.eml").is_file());
	assert!(!folder_of(&data, id).join("new/alice.eml").exists());
}

#[test]
fn an_unmarked_by_id_that_holds_data_is_left_alone() {
	let (_guard, data) = published(&["alice"]);
	let theirs = data.join("accounts").join(BY_ID);
	put(&theirs, "theirs");

	assert_eq!(adopt(&data, &[holder("alice")]).expect("move"), 0);

	assert!(theirs.join("new/theirs.eml").is_file());
	assert!(!theirs.join(CONTAINER_MARK).exists());
	assert_eq!(linked_id(&data.join("accounts/alice")), None);
	assert_eq!(read(&data, "alice", "alice").as_deref(), Some("alice"));
}

#[test]
fn an_empty_by_id_that_an_account_link_leads_to_is_not_the_container() {
	let (_guard, data) = published(&[]);
	let root = data.join("accounts");
	std::fs::create_dir_all(root.join(BY_ID)).expect("folder");
	std::os::unix::fs::symlink(BY_ID, root.join("zed")).expect("link");

	assert!(!prepare_container(&root).expect("container"));

	assert!(!root.join(BY_ID).join(CONTAINER_MARK).exists());
}

#[test]
fn a_record_that_names_no_account_makes_no_link() {
	let (_guard, data) = published(&[]);
	let root = data.join("accounts");
	std::fs::create_dir_all(&root).expect("accounts");
	assert!(prepare_container(&root).expect("container"));
	for record in ["by-id\n", "By-Id\n", "alice"] {
		let folder = folder_of(&data, AccountId::new());
		put(&folder, "kept");
		std::fs::write(folder.join(NAME_RECORD), record).expect("record");
	}

	let accounts = [holder("alice")];
	assert_eq!(relink(&data, &accounts).expect("relink"), 0);

	assert!(std::fs::symlink_metadata(root.join("alice")).is_err());
	assert_eq!(std::fs::read_dir(&root).expect("accounts").count(), 1);
}

/// Put a message of its own identifier in the inbox of the account folder
/// `folder`, holding UID 1, and return the identifier.
fn numbered(folder: &Path) -> String {
	let id = uuid::Uuid::now_v7().to_string();
	put(folder, &id);
	std::fs::write(folder.join(format!("new/{id}.uid")), "1").expect("uid");
	id
}

fn asides_under(data: &Path) -> usize {
	std::fs::read_dir(data.join("accounts").join(BY_ID))
		.expect("by-id")
		.flatten()
		.filter(|entry| entry.file_name().to_string_lossy().contains(".aside-"))
		.count()
}

#[test]
fn mail_of_a_recreated_folder_arrives_with_no_uid_of_its_own() {
	let (_guard, data) = published(&[]);
	let root = data.join("accounts");
	std::fs::create_dir_all(&root).expect("accounts");
	assert!(prepare_container(&root).expect("container"));
	let alice = holder("alice");
	let folder = folder_of(&data, alice.1);
	std::fs::create_dir_all(&folder).expect("folder");
	write_record(&folder, "alice").expect("record");
	let kept = numbered(&folder);
	// The name was written again while its link was missing.
	let inbox = numbered(&root.join("alice"));
	let filed = numbered(&root.join("alice/folders/Work"));
	std::fs::write(root.join(format!("alice/new/{inbox}.flags")), "\\Seen").expect("flags");

	for _ in 0..2 {
		adopt(&data, std::slice::from_ref(&alice)).expect("start");

		assert_eq!(read(&data, "alice", &kept).as_deref(), Some(kept.as_str()));
		let uid = |id: &str| std::fs::read_to_string(folder.join(format!("new/{id}.uid"))).ok();
		assert_eq!(uid(&kept).as_deref(), Some("1"));
		assert_eq!(
			read(&data, "alice", &inbox).as_deref(),
			Some(inbox.as_str())
		);
		assert_eq!(uid(&inbox), None, "a UID came over from another mailbox");
		assert!(folder.join(format!("new/{inbox}.flags")).is_file());
		let work = folder.join("folders/Work/new");
		assert!(work.join(format!("{filed}.eml")).is_file());
		assert!(!work.join(format!("{filed}.uid")).exists());
		assert_eq!(
			std::fs::read_dir(folder.join("new"))
				.expect("inbox")
				.flatten()
				.filter(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
				.count(),
			2
		);
		assert_eq!(asides_under(&data), 0);
	}
}

#[test]
fn a_redelivery_stopped_half_way_goes_on_and_delivers_each_once() {
	let (_guard, data) = published(&["alice"]);
	let alice = holder("alice");
	adopt(&data, std::slice::from_ref(&alice)).expect("move");
	let folder = folder_of(&data, alice.1);
	let aside = data.join("accounts").join(BY_ID).join(format!(
		"{}.aside-{}",
		alice.1,
		uuid::Uuid::now_v7()
	));
	std::fs::create_dir_all(&aside).expect("aside");
	write_record(&aside, "alice").expect("record");
	// One message had arrived, and the flags of the next one ahead of it.
	let arrived = numbered(&folder);
	let waiting = numbered(&aside);
	std::fs::write(folder.join(format!("new/{waiting}.flags")), "\\Seen").expect("flags");

	for _ in 0..2 {
		adopt(&data, std::slice::from_ref(&alice)).expect("start");

		for id in [&arrived, &waiting] {
			assert_eq!(read(&data, "alice", id).as_deref(), Some(id.as_str()));
		}
		assert!(folder.join(format!("new/{waiting}.flags")).is_file());
		assert_eq!(asides_under(&data), 0);
	}
}

#[test]
fn purging_a_name_takes_its_set_aside_folders() {
	use crate::directory_store::trace::{found, purge};

	let (_guard, data) = published(&["alice"]);
	adopt(&data, &[holder("alice")]).expect("move");
	let aside = data.join("accounts").join(BY_ID).join(format!(
		"{}.aside-{}",
		AccountId::new(),
		uuid::Uuid::now_v7()
	));
	put(&aside, "kept");
	write_record(&aside, "alice").expect("record");
	let listed = found(&data, "alice").expect("found");
	assert!(
		listed.iter().any(|place| place.contains(".aside-")),
		"{listed:?}"
	);

	purge(&data, "alice").expect("purge");

	assert!(!aside.exists(), "mail of the purged name is left");
}

#[test]
fn an_aside_that_cannot_be_handed_over_is_kept_and_the_others_go_on() {
	use std::os::unix::fs::PermissionsExt;

	let (_guard, data) = published(&["alice"]);
	let alice = holder("alice");
	adopt(&data, std::slice::from_ref(&alice)).expect("move");
	let by_id = data.join("accounts").join(BY_ID);
	let aside_of = |id: AccountId, name: &str| {
		let aside = by_id.join(format!("{id}.aside-{}", uuid::Uuid::now_v7()));
		std::fs::create_dir_all(&aside).expect("aside");
		write_record(&aside, name).expect("record");
		aside
	};
	// The account folder of bob is gone and its link dangles.
	let bob = AccountId::new();
	std::os::unix::fs::symlink(format!("{BY_ID}/{bob}"), data.join("accounts").join("bob"))
		.expect("link");
	let orphaned = aside_of(bob, "bob");
	let lost = numbered(&orphaned);
	let unreadable = aside_of(alice.1, "alice");
	numbered(&unreadable);
	let closed = unreadable.join("new");
	std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("close");
	let good = aside_of(alice.1, "alice");
	let waiting = numbered(&good);

	let started = adopt(&data, std::slice::from_ref(&alice));
	std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("open");

	started.expect("start");
	assert_eq!(
		read(&data, "alice", &waiting).as_deref(),
		Some(waiting.as_str())
	);
	assert!(!good.exists());
	assert!(unreadable.join("new").is_dir());
	assert!(orphaned.join(format!("new/{lost}.eml")).is_file());
	assert!(!folder_of(&data, bob).exists(), "a folder with no record");
}

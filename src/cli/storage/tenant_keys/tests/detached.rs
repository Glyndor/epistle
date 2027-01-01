//! Folders under `accounts/by-id` that no link leads to, or that are set aside,
//! hold mail the inventory does not list: a run refuses before it writes.

use super::base::{call, options};
use super::*;
use crate::storage::rekey::tests::fixture::{Fixture, fixture};
use crate::util::path_component::{ASIDE, BY_ID, CONTAINER_MARK, NAME_RECORD};

/// A folder under `accounts/by-id` named `name`, recording `account`, holding
/// `message` under `new/` when given. The container mark is written once.
fn detached(fx: &Fixture, name: &str, account: &str, message: Option<&[u8]>) -> PathBuf {
	let by_id = fx.data_dir().join("accounts").join(BY_ID);
	std::fs::create_dir_all(&by_id).expect("by-id");
	std::fs::write(by_id.join(CONTAINER_MARK), "").expect("mark");
	let folder = by_id.join(name);
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(NAME_RECORD), account).expect("name record");
	if let Some(body) = message {
		std::fs::create_dir_all(folder.join("new")).expect("new");
		std::fs::write(folder.join("new/0001.eml"), body).expect("message");
	}
	folder
}

fn id() -> String {
	uuid::Uuid::now_v7().to_string()
}

#[test]
fn an_unlinked_folder_with_a_message_stops_the_run_before_anything_is_written() {
	let fx = fixture();
	let alice = fx.store("alice", "new/one.eml", b"alice");
	let folder = detached(&fx, &id(), "ghost", Some(b"ghost mail"));
	let before = (std::fs::read(&alice).expect("read"), fx.files());
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains("hold messages or blobs"), "{status}");
	assert!(status.contains(&folder.display().to_string()), "{status}");
	assert!(status.contains("start the server once"), "{status}");
	assert_eq!((std::fs::read(&alice).expect("read"), fx.files()), before);
	assert!(journal::read(fx.data_dir()).expect("journal").is_none());
}

#[test]
fn a_set_aside_folder_with_a_message_stops_the_run() {
	let fx = fixture();
	let alice = fx.store("alice", "new/one.eml", b"alice");
	let folder = detached(
		&fx,
		&format!("{}{ASIDE}1700000000", id()),
		"alice",
		Some(b"set aside mail"),
	);
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains(&folder.display().to_string()), "{status}");
	assert!(
		fx.server_only()
			.decode(&std::fs::read(alice).expect("read"))
			.is_ok()
	);
}

#[test]
fn empty_unlinked_and_set_aside_folders_do_not_stop_the_run() {
	let fx = fixture();
	fx.store("alice", "new/one.eml", b"alice");
	detached(&fx, &id(), "ghost", None);
	detached(&fx, &format!("{}{ASIDE}1700000000", id()), "old", None);
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::SUCCESS, "{status}");
	assert!(!status.contains("hold messages"), "{status}");
}

#[test]
fn a_resumed_run_refuses_an_unlinked_folder_with_a_message() {
	let fx = fixture();
	fx.store("alice", "new/one.eml", b"alice");
	fx.store("bob", "new/two.eml", b"bob");
	let mut progress = Journal::new(Direction::Forward);
	progress.done.push("alice".into());
	journal::write(fx.data_dir(), &progress).expect("journal");
	let folder = detached(&fx, &id(), "ghost", Some(b"ghost mail"));
	let before = fx.files();
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains(&folder.display().to_string()), "{status}");
	assert_eq!(fx.files(), before, "nothing was rewritten");
}

/// A folder under `accounts/by-id` that records no name, holding `message`.
fn unrecorded(fx: &Fixture, name: &str, message: &[u8]) -> PathBuf {
	let by_id = fx.data_dir().join("accounts").join(BY_ID);
	std::fs::create_dir_all(by_id.join(name).join("new")).expect("folder");
	std::fs::write(by_id.join(CONTAINER_MARK), "").expect("mark");
	let path = by_id.join(name).join("new/0001.eml");
	std::fs::write(&path, message).expect("message");
	by_id.join(name)
}

#[test]
fn a_folder_with_no_name_record_and_a_message_stops_the_run_and_is_named() {
	let fx = fixture();
	let alice = fx.store("alice", "new/one.eml", b"alice");
	let folder = unrecorded(&fx, &id(), b"nameless mail");
	let before = (std::fs::read(&alice).expect("read"), fx.files());
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains(&folder.display().to_string()), "{status}");
	assert_eq!((std::fs::read(&alice).expect("read"), fx.files()), before);
	assert!(journal::read(fx.data_dir()).expect("journal").is_none());
}

#[test]
fn two_folders_with_content_are_both_named() {
	let fx = fixture();
	fx.store("alice", "new/one.eml", b"alice");
	let named = detached(&fx, &id(), "ghost", Some(b"ghost mail"));
	let nameless = unrecorded(&fx, &id(), b"nameless mail");
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains(&named.display().to_string()), "{status}");
	assert!(status.contains(&nameless.display().to_string()), "{status}");
}

#[test]
fn a_store_with_no_accounts_by_id_goes_on() {
	let fx = fixture();
	fx.store("alice", "new/one.eml", b"alice");
	assert!(!fx.data_dir().join("accounts").join(BY_ID).exists());
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::SUCCESS, "{status}");
	assert!(!status.contains("hold messages"), "{status}");
}

#[test]
fn a_rollback_refuses_an_unlinked_folder_with_a_message_before_anything_is_written() {
	let fx = fixture();
	let alice = fx.store("alice", "new/one.eml", b"alice");
	let folder = detached(&fx, &id(), "ghost", Some(b"ghost mail"));
	let before = (std::fs::read(&alice).expect("read"), fx.files());
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(false),
		&options(Direction::Rollback),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains(&folder.display().to_string()), "{status}");
	assert_eq!((std::fs::read(&alice).expect("read"), fx.files()), before);
	assert!(journal::read(fx.data_dir()).expect("journal").is_none());
}

#[test]
fn a_resumed_run_refused_for_a_folder_keeps_its_journal() {
	let fx = fixture();
	fx.store("alice", "new/one.eml", b"alice");
	fx.store("bob", "new/two.eml", b"bob");
	let mut progress = Journal::new(Direction::Forward);
	progress.done.push("alice".into());
	journal::write(fx.data_dir(), &progress).expect("journal");
	detached(&fx, &id(), "ghost", Some(b"ghost mail"));
	let (code, _, status) = call(
		&fx,
		&fx.crypto_writing(true),
		&options(Direction::Forward),
		&mut rekey::NoHooks,
	);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	let kept = journal::read(fx.data_dir())
		.expect("journal")
		.expect("the journal stays");
	assert_eq!(kept.done.len(), 1);
}

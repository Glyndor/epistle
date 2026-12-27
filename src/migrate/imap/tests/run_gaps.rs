//! What a run does with a listed message the server does not return, and
//! with mail that arrives while a folder is copied: neither stops the copy
//! of the other folders, and a message without its body is asked for again.

use super::fake_server::{FakeServer, Fault, Folder, Message, Mode};
use super::run::{DATE_1, local, mail, migrate, settings};

#[tokio::test]
async fn a_listed_message_without_a_body_is_asked_for_again_by_the_next_run() {
	let folder = Folder::new(
		"INBOX",
		"\\HasNoChildren",
		vec![
			Message::new(1, "", DATE_1, &mail("1", "one")),
			Message::new(2, "", DATE_1, &mail("2", "two")),
			Message::new(3, "", DATE_1, &mail("3", "three")),
		],
	);
	let server = FakeServer::start(Mode::Tls, '.', vec![folder]).await;
	let dir = tempfile::tempdir().expect("tempdir");
	server.set_fault(Fault::NilBody { uid: 2 });
	let (_, error) = migrate(&server, dir.path(), &settings()).await;
	assert!(error.is_none(), "{error:?}");
	assert_eq!(
		local(dir.path(), "INBOX").len(),
		2,
		"UID 2 came back without its body"
	);

	let (_, error) = migrate(&server, dir.path(), &settings()).await;
	assert!(error.is_none(), "{error:?}");
	let inbox = local(dir.path(), "INBOX");
	assert_eq!(
		inbox.len(),
		3,
		"the next run stores the message it was not sent"
	);
	assert_eq!(
		inbox.iter().filter(|m| m.2 == mail("2", "two")).count(),
		1,
		"stored once"
	);
}

#[tokio::test]
async fn mail_that_arrives_during_a_copy_does_not_stop_the_other_folders() {
	let inbox = Folder::new(
		"INBOX",
		"\\HasNoChildren",
		vec![Message::new(1, "", DATE_1, &mail("1", "one"))],
	);
	let work = Folder::new(
		"Work",
		"\\HasNoChildren",
		vec![Message::new(5, "", DATE_1, &mail("5", "work"))],
	);
	let server = FakeServer::start(Mode::Tls, '.', vec![inbox, work]).await;
	let dir = tempfile::tempdir().expect("tempdir");
	server.set_fault(Fault::ArriveAfterListing { uid: 2 });
	let (_, error) = migrate(&server, dir.path(), &settings()).await;
	assert!(error.is_none(), "{error:?}");
	let stored = local(dir.path(), "INBOX");
	assert_eq!(stored.len(), 2, "the message that arrived is copied too");
	assert!(
		stored
			.iter()
			.any(|m| m.2 == b"Message-ID: <late2@old.example>\r\n\r\nlate\r\n")
	);
	assert_eq!(local(dir.path(), "Work")[0].2, mail("5", "work"));
}

#[tokio::test]
async fn a_listed_message_left_without_its_body_holds_its_folder_at_that_uid_until_a_run_gets_it() {
	let folder = Folder::new(
		"INBOX",
		"\\HasNoChildren",
		vec![
			Message::new(1, "", DATE_1, &mail("1", "one")),
			Message::new(2, "", DATE_1, &mail("2", "two")),
			Message::new(3, "", DATE_1, &mail("3", "three")),
		],
	);
	let server = FakeServer::start(Mode::Tls, '.', vec![folder]).await;
	let dir = tempfile::tempdir().expect("tempdir");
	server.set_fault(Fault::NilBody { uid: 2 });
	let (summary, error) = migrate(&server, dir.path(), &settings()).await;
	assert!(error.is_none(), "{error:?}");
	let held: Vec<Option<u32>> = summary.folders.iter().map(|f| f.held_uid).collect();
	assert_eq!(held, [Some(2)], "the folder is held at UID 2");

	let (summary, error) = migrate(&server, dir.path(), &settings()).await;
	assert!(error.is_none(), "{error:?}");
	assert!(
		summary.folders.iter().all(|f| f.held_uid.is_none()),
		"the next run gets the message, so nothing is held"
	);
}

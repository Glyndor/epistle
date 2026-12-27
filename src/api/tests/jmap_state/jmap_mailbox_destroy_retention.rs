//! JMAP `Mailbox/set` destroy with `onDestroyRemoveEmails` takes the folder's
//! mail the way an IMAP DELETE does: under retention each message is archived
//! and the folder goes only once it is empty; a folder whose mail cannot be
//! archived stays with all of its mail.

use super::base::{TOKEN, request_with_body, test_state};
use super::router;
use axum::http::StatusCode;
use serde_json::{Value, json};

const WORK: &str = "Work";

/// `count` messages in `alice`'s folder `Work`, written the way delivery writes them.
fn work_messages(dir: &std::path::Path, count: usize) -> Vec<uuid::Uuid> {
	let new = dir
		.join("accounts")
		.join("alice")
		.join("folders")
		.join(WORK)
		.join("new");
	std::fs::create_dir_all(&new).expect("mkdir");
	(0..count)
		.map(|_| {
			let id = uuid::Uuid::now_v7();
			std::fs::write(new.join(format!("{id}.eml")), b"Subject: x\r\n\r\nbody\r\n")
				.expect("write");
			id
		})
		.collect()
}

/// The `.eml` files in `dir`, or none when it does not exist.
fn eml_count(dir: &std::path::Path) -> usize {
	std::fs::read_dir(dir)
		.map(|entries| {
			entries
				.flatten()
				.filter(|entry| entry.file_name().to_string_lossy().ends_with(".eml"))
				.count()
		})
		.unwrap_or(0)
}

async fn destroy_work(app: &axum::Router) -> Value {
	let req = json!({"methodCalls": [["Mailbox/set",
		{"accountId": "alice", "destroy": [WORK], "onDestroyRemoveEmails": true}, "d1"]]});
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0][1].clone()
}

#[tokio::test]
async fn destroying_a_folder_archives_each_of_its_messages_under_retention() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ids = work_messages(dir.path(), 3);
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));
	let reply = destroy_work(&app).await;
	assert_eq!(reply["destroyed"][0], WORK, "{reply}");
	let account = dir.path().join("accounts").join("alice");
	assert!(
		!account.join("folders").join(WORK).exists(),
		"the folder is removed once it is empty",
	);
	for id in ids {
		assert!(
			account.join(".archive").join(format!("{id}.eml")).exists(),
			"{id} is archived under retention",
		);
	}
}

#[tokio::test]
async fn destroying_a_folder_without_retention_deletes_its_mail_at_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	work_messages(dir.path(), 3);
	let app = router(test_state(dir.path(), 0));
	let reply = destroy_work(&app).await;
	assert_eq!(reply["destroyed"][0], WORK, "{reply}");
	let account = dir.path().join("accounts").join("alice");
	assert!(!account.join("folders").join(WORK).exists());
	assert!(
		!account.join(".archive").exists(),
		"retention 0 must not start archiving on its own",
	);
}

#[tokio::test]
async fn destroying_a_folder_of_many_messages_archives_all_of_them_in_steps() {
	let dir = tempfile::tempdir().expect("tempdir");
	work_messages(dir.path(), 1200);
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));
	let reply = destroy_work(&app).await;
	assert_eq!(reply["destroyed"][0], WORK, "{reply}");
	let account = dir.path().join("accounts").join("alice");
	assert!(!account.join("folders").join(WORK).exists());
	assert_eq!(
		eml_count(&account.join(".archive")),
		1200,
		"every message of the folder is archived",
	);
}

#[tokio::test]
async fn destroying_a_folder_keeps_all_its_mail_when_the_archive_cannot_be_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	work_messages(dir.path(), 3);
	let account = dir.path().join("accounts").join("alice");
	// The archive directory is a file, so no message can be moved into it.
	std::fs::write(account.join(".archive"), b"not a directory").expect("blocker");
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));
	let reply = destroy_work(&app).await;
	assert_eq!(
		reply["notDestroyed"][WORK]["type"], "serverFail",
		"a removal that did not finish is a server failure: {reply}",
	);
	assert_eq!(
		eml_count(&account.join("folders").join(WORK).join("new")),
		3,
		"every message stays in the folder",
	);
}

#[tokio::test]
async fn destroying_a_folder_that_does_not_exist_answers_not_found() {
	let dir = tempfile::tempdir().expect("tempdir");
	work_messages(dir.path(), 1);
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));
	let req = json!({"methodCalls": [["Mailbox/set",
		{"accountId": "alice", "destroy": ["Nowhere"], "onDestroyRemoveEmails": true}, "d1"]]});
	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let reply = &body["methodResponses"][0][1];
	assert_eq!(
		reply["notDestroyed"]["Nowhere"]["type"], "notFound",
		"{reply}"
	);
}

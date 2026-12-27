//! `Email/set` create with `References` (RFC 8621 section 4.6): a reply that
//! names a stored message joins the thread of that message.

use super::super::jmap_email_create::{app, create};
use super::jmap_threads::{call, store, thread_id};
use serde_json::json;

#[tokio::test]
async fn a_created_reply_joins_the_thread_of_the_message_it_references() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");

	let got = create(&app, json!({"subject": "Re: Plan", "references": ["1@x"]})).await;
	let id = got["created"]["e"]["id"].as_str().expect("id").to_string();
	assert_eq!(got["created"]["e"]["threadId"], json!(first), "{got}");
	assert_eq!(thread_id(&app, &id).await, json!(first));
	let threads = call(&app, "Thread/get", json!({"ids": [first]})).await;
	assert_eq!(
		threads["list"][0]["emailIds"],
		json!([first, id]),
		"{threads}"
	);
}

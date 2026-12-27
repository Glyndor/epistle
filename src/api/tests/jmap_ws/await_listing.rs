//! A WebSocket request that creates a message waits for the first listing of
//! its account, as an HTTP request does, before the create is dispatched.

use std::sync::Arc;

use serde_json::{Value, json};

use super::revoke::{CAROL, Client, ws_state};
use crate::storage::BlobBackend;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_in_a_frame_waits_for_the_first_listing_of_its_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _store) = ws_state(dir.path());
	let backend: Arc<dyn BlobBackend> = super::super::remote_blobs::remote(true, true);
	let state = state
		.with_blob_backend(backend)
		.with_quota(super::super::remote_blobs::QUOTA);
	let frame = json!({
		"@type": "Request",
		"id": "awaited",
		"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
		"methodCalls": [["Email/set", {"accountId": "carol", "create": {"e": {
			"mailboxIds": {"INBOX": true},
			"from": [{"email": "carol@example.org"}],
			"to": [{"email": "bob@elsewhere.example"}],
			"subject": "awaited",
			"textBody": [{"partId": "t"}], "bodyValues": {"t": {"value": "hello"}},
		}}}, "c1"]],
	});
	let mut client = Client::open(state.clone(), CAROL).await;

	client.send(&frame).await;
	let reply: Value = client.next_json().await;

	assert!(
		reply["methodResponses"][0][1]["created"]["e"]["id"].is_string(),
		"{reply}"
	);
}

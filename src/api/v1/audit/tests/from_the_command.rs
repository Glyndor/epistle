//! What a key confined to a domain sees of the changes a command made.

use super::*;
use crate::cli::account::actions::{protocols_with_store, set_name_with_store};

#[tokio::test]
async fn a_confined_key_sees_the_account_changes_a_command_made() {
	let world = world(30);
	// The store of a command: it reads the accounts and publishes nothing.
	let store = AccountStore::open(
		&world.data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	{
		let _log = scoped(Some(AuditLog::new(&world.data)));
		let mut out = Vec::new();
		let _ = set_name_with_store(&store, "alice", "Alice A", &mut out, false);
		let _ = protocols_with_store(&store, "alice", None, &mut out, false);
	}

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		names(&body),
		["account.services_changed", "account.display_name_changed"],
		"{body}"
	);
	for event in body["events"].as_array().expect("events") {
		assert_eq!(event["account"], json!(world.alice), "{body}");
	}
}

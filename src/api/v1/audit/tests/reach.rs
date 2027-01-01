//! What a confined or bound key reaches of the accounts, and what finding it
//! out costs.

use std::collections::HashMap;

use super::*;

fn put(world: &World, fields: &[(&str, Value)]) {
	AuditLog::new(&world.data)
		.append(now_epoch(), "account.disabled", fields)
		.expect("append");
}

async fn listing(app: &Router, path: &str, token: &str) -> Value {
	let (status, body) = request(app, "GET", path, Some(token)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body
}

#[tokio::test]
async fn the_domain_of_a_line_neither_closes_nor_opens_a_reached_account() {
	let world = world(30);
	put(
		&world,
		&[
			("account", json!(world.alice)),
			("domain", json!("other.example.org")),
		],
	);
	let body = listing(&world.app, "/api/v1/audit", CONFINED).await;
	assert_eq!(names(&body), ["account.disabled"]);
	let body = listing(&world.app, "/api/v1/audit", TENANT).await;
	assert_eq!(names(&body), [""; 0]);
}

#[tokio::test]
async fn a_key_bound_to_an_account_sees_nothing_of_the_audit_log() {
	let world = world(30);
	seed(&world);
	let secret = "audit-bound-auditor-secret";
	let mut bound = key("bound-auditor", secret, &["audit:read"], &[]);
	bound.account = Some("alice".to_string());
	ApiKeyStore::open(&world.data)
		.expect("key store")
		.add(bound)
		.expect("add key");
	let store = AccountStore::open(
		&world.data,
		vec!["example.org".to_string()],
		HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	let app = router(state_over(&world.data, Arc::new(store)).with_audit_keep_days(30));
	let (status, body) = request(&app, "GET", "/api/v1/audit", Some(secret)).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert!(body.get("events").is_none(), "{body}");
}

#[tokio::test]
async fn a_static_account_with_no_identifier_is_not_listed_to_a_confined_key() {
	let world = world(30);
	let service = crate::config::Account {
		name: "service".to_string(),
		addresses: vec!["service@example.org".to_string()],
		password_hash: None,
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		display_name: None,
		allowed_protocols: None,
		send: None,
		receive: None,
	};
	let store = AccountStore::open(
		&world.data,
		vec!["example.org".to_string()],
		HashMap::new(),
		vec![service],
	)
	.expect("open store");
	let app = router(state_over(&world.data, Arc::new(store)).with_audit_keep_days(30));
	put(
		&world,
		&[
			("account", json!(crate::log_id::legacy("service"))),
			("domain", json!("example.org")),
		],
	);
	let body = listing(&app, "/api/v1/audit", CONFINED).await;
	assert_eq!(names(&body), [""; 0]);
	let body = listing(&app, "/api/v1/audit", AUDITOR).await;
	assert_eq!(names(&body), ["account.disabled"]);
}

/// The log names a configured account and a dynamic one of the same name by
/// one pseudonym: the pair spans two tenants and neither key reaches it.
#[tokio::test]
async fn a_name_two_tenants_hold_is_listed_to_no_confined_key() {
	let world = world(30);
	let file = world.data.join("accounts.toml");
	std::fs::write(&file, "").expect("empty");
	let configured = crate::config::Account {
		name: "carol".to_string(),
		addresses: vec!["carol@example.org".to_string()],
		password_hash: None,
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		display_name: None,
		allowed_protocols: None,
		send: None,
		receive: None,
	};
	let store = AccountStore::open(
		&world.data,
		vec!["example.org".to_string()],
		HashMap::new(),
		vec![configured],
	)
	.expect("open store");
	store.assign_account_ids().expect("ids");
	// The store refuses to create this pair; a hand-edited file holds it.
	std::fs::write(
		&file,
		"[[accounts]]\nname = \"carol\"\naddresses = [\"carol@other.example.org\"]\npassword_hash = \"$argon2id$stub\"\n",
	)
	.expect("write");
	let carol = {
		let held = store.hold_accounts().expect("hold");
		crate::log_id::of(&held.id_of("carol").expect("carol has an id"))
	};
	let app = router(state_over(&world.data, Arc::new(store)).with_audit_keep_days(30));
	put(&world, &[("account", json!(carol))]);
	put(
		&world,
		&[
			("account", json!(carol)),
			("domain", json!("other.example.org")),
		],
	);
	for token in [CONFINED, TENANT] {
		let body = listing(&app, "/api/v1/audit", token).await;
		assert_eq!(names(&body), [""; 0], "{token}");
	}
	let body = listing(&app, "/api/v1/audit", AUDITOR).await;
	assert_eq!(names(&body), ["account.disabled"; 2]);
}

#[tokio::test]
async fn accounts_that_cannot_be_read_fail_the_listing() {
	let world = world(30);
	seed(&world);
	std::fs::write(world.data.join("accounts.toml"), "accounts = [").expect("write");
	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
	assert!(body.get("events").is_none(), "{body}");
	assert!(!body.to_string().contains("accounts"), "{body}");
}

#[tokio::test]
async fn the_route_pages_through_the_log_with_its_cursor() {
	let world = world(30);
	seed(&world);
	let first = listing(&world.app, "/api/v1/audit?limit=2", AUDITOR).await;
	assert_eq!(names(&first), ["ban.added", "domain.removed"]);
	let cursor = first["next_cursor"].as_str().expect("cursor");
	let path = format!("/api/v1/audit?limit=2&cursor={cursor}");
	let second = listing(&world.app, &path, AUDITOR).await;
	assert_eq!(names(&second), ["domain.added", "account.disabled"]);
	assert_eq!(second["kept"], true);
}

#[tokio::test]
async fn a_listing_reads_the_accounts_once_and_looks_none_up_by_name() {
	let world = world(30);
	seed(&world);
	for name in ["bob", "carol", "dave"] {
		crate::test_support::accounts::add(world.state.store(), name);
	}
	let (reads, lookups) = world.state.store().held_tally();
	listing(&world.app, "/api/v1/audit", CONFINED).await;
	assert_eq!(world.state.store().held_tally(), (reads + 1, lookups));
}

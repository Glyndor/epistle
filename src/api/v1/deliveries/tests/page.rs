//! Order, paging and the `until` filter of `GET /api/v1/deliveries`.

use axum::http::StatusCode;
use base64::Engine as _;
use serde_json::Value;

use super::base::{record, state_with_log, write_records};
use crate::api::api_keys::ApiKey;
use crate::api::router;
use crate::api::tests::base::{TOKEN, request, test_state};
use crate::directory_store::DynamicAccount;
use crate::storage::{DEFAULT_DELIVERY_LOG_DAYS, DeliveryLog, DeliveryOutcome, DeliveryRecord};

/// 2023-11-14 at 12:00 UTC.
const NOON: u64 = 1_699_963_200;

fn to(time: u64, account: &str, recipient: &str) -> DeliveryRecord {
	record(time, Some(account), recipient, DeliveryOutcome::Delivered)
}

async fn get(app: &axum::Router, query: &str, token: &str) -> (StatusCode, Value) {
	request(
		app,
		"GET",
		&format!("/api/v1/deliveries{query}"),
		Some(token),
	)
	.await
}

fn recipients(body: &Value) -> Vec<String> {
	body["entries"]
		.as_array()
		.expect("entries")
		.iter()
		.map(|entry| entry["recipient"].as_str().expect("recipient").to_string())
		.collect()
}

#[tokio::test]
async fn a_busy_day_gives_the_latest_records_and_a_cursor_to_the_rest() {
	let dir = tempfile::tempdir().expect("tempdir");
	let records: Vec<_> = (0..150)
		.map(|i| to(NOON + i, "alice", &format!("r{i}@elsewhere.example")))
		.collect();
	write_records(dir.path(), &records);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?limit=100", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK);
	let first = recipients(&body);
	assert_eq!(first.len(), 100);
	assert_eq!(first[0], "r149@elsewhere.example");
	assert_eq!(first[99], "r50@elsewhere.example");
	let cursor = body["next_cursor"].as_str().expect("cursor").to_string();
	assert!(cursor.starts_with("d1."), "the cursor is sealed: {cursor}");

	write_records(
		dir.path(),
		&[to(NOON + 200, "alice", "late@elsewhere.example")],
	);
	let (status, body) = get(&app, &format!("?limit=100&cursor={cursor}"), TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK);
	let second = recipients(&body);
	assert_eq!(second.len(), 50);
	assert_eq!(second[0], "r49@elsewhere.example");
	assert_eq!(second[49], "r0@elsewhere.example");
	assert!(body.get("next_cursor").is_none(), "{body}");

	let (_, body) = get(&app, "?limit=1", TOKEN.as_str()).await;
	assert_eq!(recipients(&body), ["late@elsewhere.example"]);
}

#[tokio::test]
async fn filters_hold_across_pages_and_days() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON - 86_400, "alice", "old@elsewhere.example"),
			to(NOON - 86_400 + 1, "bob", "skip@elsewhere.example"),
			to(NOON, "alice", "mid@elsewhere.example"),
			to(NOON + 10, "alice", "new@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let mut query = "?account=alice&limit=1".to_string();
	let mut found = Vec::new();
	loop {
		let (status, body) = get(&app, &query, TOKEN.as_str()).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		found.extend(recipients(&body));
		let Some(cursor) = body["next_cursor"].as_str() else {
			break;
		};
		query = format!("?account=alice&limit=1&cursor={cursor}");
		assert!(found.len() <= 3, "{found:?}");
	}
	assert_eq!(
		found,
		[
			"new@elsewhere.example",
			"mid@elsewhere.example",
			"old@elsewhere.example"
		]
	);
}

#[tokio::test]
async fn until_is_the_upper_bound_of_the_window() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 10, "alice", "b@elsewhere.example"),
			to(NOON + 20, "alice", "c@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?until=2023-11-14T12:00:10Z", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(
		recipients(&body),
		["b@elsewhere.example", "a@elsewhere.example"]
	);
	for query in [
		"?until=tomorrow",
		"?since=2023-11-14T12:00:10Z&until=2023-11-14T12:00:00Z",
	] {
		let (status, body) = get(&app, query, TOKEN.as_str()).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
		assert_eq!(body["error"]["code"], "invalid_input", "{query}");
	}
}

#[tokio::test]
async fn a_cursor_this_server_did_not_issue_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(state_with_log(dir.path()));
	for cursor in [
		"",
		"nonsense",
		"d1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	] {
		let (status, body) = get(&app, &format!("?cursor={cursor}"), TOKEN.as_str()).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{cursor:?}: {body}");
		assert_eq!(body["error"]["code"], "invalid_input", "{cursor:?}");
	}
}

#[tokio::test]
async fn a_confined_key_pages_only_its_own_records() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "carol", "theirs0@elsewhere.example"),
			to(NOON + 1, "alice", "mine1@elsewhere.example"),
			to(NOON + 2, "carol", "theirs1@elsewhere.example"),
			to(NOON + 3, "alice", "mine2@elsewhere.example"),
			to(NOON + 4, "carol", "theirs2@elsewhere.example"),
		],
	);
	let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("keys");
	keys.add(crate::api::api_keys::ApiKey {
		label: "bound".to_string(),
		hash: crate::api::api_keys::sha256_hash("bound-secret"),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["read".to_string()],
		grants: Vec::new(),
		domains: Vec::new(),
		account: Some("alice".to_string()),
		account_id: None,
		auto_submitted: false,
	})
	.expect("add");
	drop(keys);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?limit=1", "bound-secret").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["mine2@elsewhere.example"]);
	let cursor = body["next_cursor"].as_str().expect("cursor");
	let (status, body) = get(&app, &format!("?limit=1&cursor={cursor}"), "bound-secret").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["mine1@elsewhere.example"]);
	// Only records of others are left, so this is the last page.
	assert!(body.get("next_cursor").is_none(), "{body}");
}

#[tokio::test]
async fn until_and_a_cursor_page_the_same_window() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 10, "alice", "b@elsewhere.example"),
			to(NOON + 20, "alice", "c@elsewhere.example"),
			to(NOON + 30, "alice", "after@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?until=2023-11-14T12:00:20Z&limit=2", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		recipients(&body),
		["c@elsewhere.example", "b@elsewhere.example"]
	);
	let cursor = body["next_cursor"].as_str().expect("cursor").to_string();
	let (status, body) = get(
		&app,
		&format!("?until=2023-11-14T12:00:20Z&limit=2&cursor={cursor}"),
		TOKEN.as_str(),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["a@elsewhere.example"]);
	assert!(body.get("next_cursor").is_none(), "{body}");
}

#[tokio::test]
async fn since_equal_to_until_gives_the_record_of_that_second() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 1, "alice", "b@elsewhere.example"),
			to(NOON + 2, "alice", "c@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(
		&app,
		"?since=2023-11-14T12:00:01Z&until=2023-11-14T12:00:01Z",
		TOKEN.as_str(),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["b@elsewhere.example"]);
}

#[tokio::test]
async fn since_tomorrow_is_refused_and_names_since() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?since=tomorrow", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"]["code"], "invalid_input", "{body}");
	assert!(body.to_string().contains("since"), "{body}");
}

#[tokio::test]
async fn an_empty_since_is_no_bound() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 1, "alice", "b@elsewhere.example"),
			to(NOON + 2, "alice", "c@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?since=", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		recipients(&body),
		[
			"c@elsewhere.example",
			"b@elsewhere.example",
			"a@elsewhere.example"
		]
	);
}

#[tokio::test]
async fn limit_zero_gives_one_entry() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 1, "alice", "b@elsewhere.example"),
			to(NOON + 2, "alice", "c@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?limit=0", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["c@elsewhere.example"]);
}

/// A key confined to `example.org`, with the manage read the list needs.
fn domain_key() -> ApiKey {
	ApiKey {
		label: "example-org".to_string(),
		hash: crate::api::api_keys::sha256_hash("domain-secret"),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["read".to_string(), "manage:read".to_string()],
		grants: Vec::new(),
		domains: vec!["example.org".to_string()],
		account: None,
		account_id: None,
		auto_submitted: false,
	}
}

/// Records of `alice` inside the domain, of `alice` from outside it, a record
/// with no account, and a record of `carol` from outside; the key is
/// confined to `example.org`.
fn write_confined_world(dir: &std::path::Path) {
	let mut inside = to(NOON, "alice", "inside@elsewhere.example");
	inside.from = "alice@example.org".into();
	let mut outside_sender = to(NOON + 1, "alice", "outside-sender@elsewhere.example");
	outside_sender.from = "carol@other.example".into();
	let orphan = record(
		NOON + 2,
		None,
		"orphan@elsewhere.example",
		DeliveryOutcome::Delivered,
	);
	let mut carol = to(NOON + 3, "carol", "carol@elsewhere.example");
	carol.from = "carol@other.example".into();
	write_records(dir, &[inside, outside_sender, orphan, carol]);
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("keys");
	keys.add(domain_key()).expect("add key");
	drop(keys);
}

#[tokio::test]
async fn a_key_confined_to_a_domain_never_sees_an_accountless_or_outside_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_confined_world(dir.path());
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "", "domain-secret").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["inside@elsewhere.example"]);
}

#[tokio::test]
async fn an_account_out_of_reach_gives_the_keys_own_view() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_confined_world(dir.path());
	let app = router(state_with_log(dir.path()));
	for query in ["?account=carol", "?account=alice"] {
		let (status, body) = get(&app, query, "domain-secret").await;
		assert_eq!(status, StatusCode::OK, "{query}: {body}");
		assert_eq!(recipients(&body), ["inside@elsewhere.example"], "{query}");
	}
}

/// A dynamic account, as `held.rs` makes it.
fn dana() -> DynamicAccount {
	DynamicAccount {
		name: "dana".to_string(),
		addresses: vec!["dana@example.org".to_string()],
		password_hash: "$argon2id$stub".to_string(),
		..DynamicAccount::default()
	}
}

#[tokio::test]
async fn an_account_given_to_another_holder_between_two_pages_gives_none_of_the_former() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = test_state(dir.path(), 0);
	first.store().add(dana()).expect("make dana");
	first.store().assign_account_ids().expect("identifiers");
	let old = first
		.store()
		.account_id("dana")
		.expect("dana holds an identifier");
	drop(first);
	// The key was made while the first `dana` held the name.
	let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("keys");
	keys.add(ApiKey {
		label: "dana".to_string(),
		hash: crate::api::api_keys::sha256_hash("dana-secret"),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["read".to_string()],
		grants: Vec::new(),
		domains: Vec::new(),
		account: Some("dana".to_string()),
		account_id: None,
		auto_submitted: false,
	})
	.expect("add key");
	drop(keys);
	let state = test_state(dir.path(), 0).with_delivery_log_days(DEFAULT_DELIVERY_LOG_DAYS);
	let log = DeliveryLog::open(dir.path(), DEFAULT_DELIVERY_LOG_DAYS);
	log.append_stamped(&to(NOON, "dana", "former0@elsewhere.example"), Some(old))
		.expect("append");
	log.append_stamped(
		&to(NOON + 1, "dana", "former1@elsewhere.example"),
		Some(old),
	)
	.expect("append");
	let app = router(state.clone());
	let (status, body) = get(&app, "?limit=1", "dana-secret").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), ["former1@elsewhere.example"]);
	let cursor = body["next_cursor"].as_str().expect("cursor").to_string();

	// The name changes hands between the two pages.
	state.store().remove("dana").expect("remove dana");
	crate::directory_store::trace::purge(dir.path(), "dana").expect("purge dana");
	state.store().add(dana()).expect("make dana again");
	state
		.store()
		.assign_account_ids()
		.expect("identifiers again");
	let (status, body) = get(&app, &format!("?limit=1&cursor={cursor}"), "dana-secret").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(recipients(&body), Vec::<String>::new(), "{body}");
	assert!(body.get("next_cursor").is_none(), "{body}");
}

#[tokio::test]
async fn a_delivery_marker_is_refused_by_the_queue_route() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 1, "alice", "b@elsewhere.example"),
		],
	);
	let app = router(test_state(dir.path(), 2).with_delivery_log_days(DEFAULT_DELIVERY_LOG_DAYS));
	let (status, body) = get(&app, "?limit=1", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let delivery_marker = body["next_cursor"]
		.as_str()
		.expect("delivery cursor")
		.to_string();
	assert!(delivery_marker.starts_with("d1."), "{delivery_marker}");
	let (status, body) = request(
		&app,
		"GET",
		&format!("/api/v1/queue?limit=1&cursor={delivery_marker}"),
		Some(TOKEN.as_str()),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"]["code"], "invalid_input", "{body}");
}

#[tokio::test]
async fn a_delivery_marker_shows_neither_the_day_nor_the_position() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_records(
		dir.path(),
		&[
			to(NOON, "alice", "a@elsewhere.example"),
			to(NOON + 1, "alice", "b@elsewhere.example"),
		],
	);
	let app = router(state_with_log(dir.path()));
	let (status, body) = get(&app, "?limit=1", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let marker = body["next_cursor"].as_str().expect("cursor").to_string();
	// What a client receives: the marker's bytes once the prefix is stripped.
	let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
		.decode(&marker["d1.".len()..])
		.expect("base64");
	assert!(
		!raw.windows(b"2023-11-14".len())
			.any(|window| window == b"2023-11-14"),
		"the day shows in the marker"
	);

	// A second request that ends at the same position gets another marker,
	// and both markers continue to the same next record.
	let (status, again) = get(&app, "?limit=1", TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{again}");
	let other = again["next_cursor"].as_str().expect("cursor").to_string();
	assert_ne!(other, marker);
	let (status, first) = get(&app, &format!("?limit=1&cursor={marker}"), TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{first}");
	let (status, second) = get(&app, &format!("?limit=1&cursor={other}"), TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{second}");
	assert_eq!(recipients(&first), ["a@elsewhere.example"]);
	assert_eq!(recipients(&second), recipients(&first));
}

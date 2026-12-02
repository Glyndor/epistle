//! `id` of a SCIM user is the identifier of the account, and every route that
//! takes an `{id}` also takes the name.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::base::{SCIM_KEY_SECRET, app, build_state, send};
use crate::api::ApiState;

/// Create `alice` and return her identifier.
async fn alice(state: &ApiState) -> String {
	let create = json!({
		"userName": "alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
		"password": "Correct-Horse-Battery-9"
	});
	let (status, body) = send(
		&app(state.clone()),
		"POST",
		"/scim/v2/Users",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&create),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
	state
		.store()
		.account_id("alice")
		.expect("the account holds an identifier")
		.to_string()
}

async fn call(
	state: &ApiState,
	method: &str,
	path: &str,
	body: Option<&Value>,
) -> (StatusCode, Value) {
	send(
		&app(state.clone()),
		method,
		path,
		Some(SCIM_KEY_SECRET.as_str()),
		body,
	)
	.await
}

#[tokio::test]
async fn get_by_identifier_and_by_name_return_the_same_user() {
	let (_dir, state) = build_state();
	let id = alice(&state).await;

	let (status, by_id) = call(&state, "GET", &format!("/scim/v2/Users/{id}"), None).await;
	assert_eq!(status, StatusCode::OK, "{by_id}");
	let (status, by_name) = call(&state, "GET", "/scim/v2/Users/alice", None).await;
	assert_eq!(status, StatusCode::OK, "{by_name}");

	assert_eq!(by_id, by_name);
	assert_eq!(by_id["id"], id.as_str());
	assert_eq!(by_id["userName"], "alice");
}

#[tokio::test]
async fn the_list_shows_the_identifier_as_id() {
	let (_dir, state) = build_state();
	let id = alice(&state).await;
	let (status, body) = call(&state, "GET", "/scim/v2/Users", None).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["Resources"][0]["id"], id.as_str());
	assert_eq!(body["Resources"][0]["userName"], "alice");
}

#[tokio::test]
async fn an_identifier_no_account_holds_is_not_found() {
	let (_dir, state) = build_state();
	alice(&state).await;
	let unknown = uuid::Uuid::now_v7();
	let (status, body) = call(&state, "GET", &format!("/scim/v2/Users/{unknown}"), None).await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn put_and_patch_by_identifier_keep_the_user_name() {
	let (_dir, state) = build_state();
	let id = alice(&state).await;
	let replace = json!({
		"userName": "alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
	});
	let (status, body) = call(
		&state,
		"PUT",
		&format!("/scim/v2/Users/{id}"),
		Some(&replace),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["id"], id.as_str());

	let patch = json!({"Operations": [{"op": "replace", "path": "active", "value": false}]});
	let (status, body) = call(
		&state,
		"PATCH",
		&format!("/scim/v2/Users/{id}"),
		Some(&patch),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["id"], id.as_str());
	assert_eq!(body["active"], false);
}

#[tokio::test]
async fn put_by_identifier_still_refuses_a_new_user_name() {
	let (_dir, state) = build_state();
	let id = alice(&state).await;
	let rename = json!({
		"userName": "carol",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
	});
	let (status, body) = call(
		&state,
		"PUT",
		&format!("/scim/v2/Users/{id}"),
		Some(&rename),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn delete_by_identifier_removes_the_account() {
	let (_dir, state) = build_state();
	let id = alice(&state).await;
	let (status, _) = call(&state, "DELETE", &format!("/scim/v2/Users/{id}"), None).await;
	assert_eq!(status, StatusCode::NO_CONTENT);
	let (status, _) = call(&state, "GET", "/scim/v2/Users/alice", None).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

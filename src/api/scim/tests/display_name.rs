//! SCIM `displayName` is the account's display name: stored on create,
//! replaced by PUT and PATCH, returned as given, and never the identifier.

use axum::http::StatusCode;

use super::base::*;

async fn call(
	state: &crate::api::state::ApiState,
	method: &str,
	path: &str,
	body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
	send(
		&app(state.clone()),
		method,
		path,
		Some(SCIM_KEY_SECRET.as_str()),
		body.as_ref(),
	)
	.await
}

#[tokio::test]
async fn display_name_round_trips_through_create_put_and_patch() {
	let (_dir, state) = build_state();
	let user = |display: &str| {
		serde_json::json!({
			"userName": "dana",
			"displayName": display,
			"active": true,
			"emails": [{"value": "dana@example.org"}],
		})
	};
	let (status, body) = call(&state, "POST", "/scim/v2/Users", Some(user("Dana ÖZTÜRK"))).await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
	assert_eq!(body["displayName"], "Dana ÖZTÜRK");
	let (_, body) = call(&state, "GET", "/scim/v2/Users/dana", None).await;
	assert_eq!(body["displayName"], "Dana ÖZTÜRK");
	assert_eq!(
		state.store().display_name("dana").as_deref(),
		Some("Dana ÖZTÜRK")
	);

	let (status, body) = call(&state, "PUT", "/scim/v2/Users/dana", Some(user("Dana Ö."))).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["displayName"], "Dana Ö.");

	let patch = serde_json::json!({
		"Operations": [{"op": "replace", "path": "displayName", "value": "D. Öztürk"}]
	});
	let (status, body) = call(&state, "PATCH", "/scim/v2/Users/dana", Some(patch)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["displayName"], "D. Öztürk");
	assert_eq!(
		state.store().display_name("dana").as_deref(),
		Some("D. Öztürk")
	);
}

#[tokio::test]
async fn without_a_display_name_the_identifier_is_not_shown_as_one() {
	let (_dir, state) = build_state();
	let user = serde_json::json!({
		"userName": "erin",
		"active": true,
		"emails": [{"value": "erin@example.org"}],
	});
	let (status, body) = call(&state, "POST", "/scim/v2/Users", Some(user)).await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
	assert_eq!(body.get("displayName"), None, "{body}");
}

/// The account `alice`, named "Alice", for the PATCH tests below.
async fn alice_named_alice(state: &crate::api::state::ApiState) {
	let user = serde_json::json!({
		"userName": "alice",
		"displayName": "Alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
	});
	let (status, body) = call(state, "POST", "/scim/v2/Users", Some(user)).await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// A display name that is not a JSON string is refused as an invalid value; it
/// is not read as an empty name, which would clear the name.
#[tokio::test]
async fn a_patched_display_name_that_is_not_a_string_is_refused_and_kept() {
	let (_dir, state) = build_state();
	alice_named_alice(&state).await;
	for value in [
		serde_json::json!(42),
		serde_json::Value::Null,
		serde_json::json!(["x"]),
		serde_json::json!({"a": 1}),
		serde_json::json!(true),
		serde_json::json!(false),
	] {
		let patch = serde_json::json!({
			"Operations": [{"op": "replace", "path": "displayName", "value": value}]
		});
		let (status, body) = call(&state, "PATCH", "/scim/v2/Users/alice", Some(patch)).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{value}: {body}");
		assert_eq!(
			state.store().display_name("alice").as_deref(),
			Some("Alice"),
			"{value}"
		);
	}
}

/// A PUT whose displayName is a number, an array, an object or a boolean is
/// refused by the JSON extractor with 422 before any code reads it, and the name
/// stays. The answer is plain text, so it is read without parsing.
#[tokio::test]
async fn a_put_display_name_of_the_wrong_json_type_is_refused_with_422_and_kept() {
	let (_dir, state) = build_state();
	alice_named_alice(&state).await;
	for value in [
		serde_json::json!(42),
		serde_json::json!(["x"]),
		serde_json::json!({"a": 1}),
		serde_json::json!(true),
		serde_json::json!(false),
	] {
		let put = serde_json::json!({
			"userName": "alice",
			"displayName": value,
			"active": true,
			"emails": [{"value": "alice@example.org"}],
		});
		let (status, body) = send_raw(
			&app(state.clone()),
			"PUT",
			"/scim/v2/Users/alice",
			Some(SCIM_KEY_SECRET.as_str()),
			Some(&put),
		)
		.await;
		assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{value}: {body}");
		assert_eq!(
			state.store().display_name("alice").as_deref(),
			Some("Alice"),
			"{value}"
		);
	}
}

/// A PUT whose displayName is `null` reads as no display name: `Option<String>`
/// takes `null` as absent, and PUT replaces the account, so the name is cleared.
#[tokio::test]
async fn a_put_with_a_null_display_name_clears_it() {
	let (_dir, state) = build_state();
	alice_named_alice(&state).await;
	let put = serde_json::json!({
		"userName": "alice",
		"displayName": serde_json::Value::Null,
		"active": true,
		"emails": [{"value": "alice@example.org"}],
	});
	let (status, body) = send_raw(
		&app(state.clone()),
		"PUT",
		"/scim/v2/Users/alice",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&put),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(state.store().display_name("alice"), None);
}

/// The explicit way to clear a display name is a PATCH with an empty string
/// value. (`op: remove` is refused: "`remove` operations are not supported".)
#[tokio::test]
async fn an_empty_string_patched_as_the_display_name_clears_it() {
	let (_dir, state) = build_state();
	alice_named_alice(&state).await;
	let patch = serde_json::json!({
		"Operations": [{"op": "replace", "path": "displayName", "value": ""}]
	});
	let (status, body) = call(&state, "PATCH", "/scim/v2/Users/alice", Some(patch)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(state.store().display_name("alice"), None);
}

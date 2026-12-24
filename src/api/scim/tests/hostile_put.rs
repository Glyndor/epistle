//! A PUT is refused as a whole when its display name carries a control or a
//! bidirectional character: the stored name and the addresses stay as they were.

use super::base::{SCIM_KEY_SECRET, app, build_state, send};
use axum::http::StatusCode;
use serde_json::json;

async fn create_alice(state: &crate::api::ApiState) {
	let user = json!({
		"userName": "alice",
		"displayName": "Alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
	});
	let (status, body) = send(
		&app(state.clone()),
		"POST",
		"/scim/v2/Users",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&user),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// Tab, NUL, line feed and U+202E (right-to-left override) are each refused with
/// 400; `alice` keeps the name `Alice` and her addresses.
#[tokio::test]
async fn a_put_with_a_control_or_bidi_character_in_the_display_name_is_refused() {
	let (_dir, state) = build_state();
	create_alice(&state).await;
	let before = state.store().dynamic("alice").expect("alice");
	for raw in ["a\tb", "a\u{0}b", "a\nb", "a\u{202E}b"] {
		let body = json!({
			"userName": "alice",
			"active": true,
			"displayName": raw,
			"emails": [{"value": "alice@example.org"}],
		});
		let (status, answer) = send(
			&app(state.clone()),
			"PUT",
			"/scim/v2/Users/alice",
			Some(SCIM_KEY_SECRET.as_str()),
			Some(&body),
		)
		.await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{raw:?}: {answer}");
		let now = state.store().dynamic("alice").expect("alice stays");
		assert_eq!(now.display_name.as_deref(), Some("Alice"), "{raw:?}");
		assert_eq!(now.addresses, before.addresses, "{raw:?}");
	}
}

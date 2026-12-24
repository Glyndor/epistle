//! The administrator writes a key confined while the write waits at the
//! account store's lock must not reach: each is refused, and the administrator
//! is left as it was. The held harness is the one in `held_commit`.

use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};

use super::held_commit::{
	DOMAIN, PRIOR, SECRET, confine, held_answer, held_request, password, state_with,
};

/// A state whose `[api] admins` are `admins`, with the key `scope`.
fn admins_state(dir: &Path, scope: &str, admins: &[&str]) -> crate::api::ApiState {
	state_with(dir, scope).with_admins(admins.iter().map(|a| a.to_string()).collect())
}

/// [`held_answer`] read as the status and the body text.
async fn held_text(
	state: &crate::api::ApiState,
	method: &str,
	path: &str,
	payload: Value,
	change: impl FnOnce(),
) -> (StatusCode, String) {
	let request = Request::builder()
		.method(method)
		.uri(path)
		.header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(payload.to_string()))
		.expect("request");
	let answer = held_answer(state, request, change).await;
	let status = answer.status();
	let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
		.await
		.expect("body");
	(status, String::from_utf8_lossy(&bytes).into_owned())
}

/// A key confined before the SCIM create of `root`, an administrator's name,
/// writes nothing: the name is refused and no account `root` is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_key_does_not_create_an_administrator_over_scim() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = admins_state(dir.path(), "scim", &["dyna", "root"]);
	let payload = json!({
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "root",
		"active": true,
		"emails": [{"value": "root@example.org"}],
		"password": password(),
	});
	let status = held_request(&state, "POST", "/scim/v2/Users", payload, || {
		confine(&state, dir.path(), DOMAIN);
	})
	.await;
	assert!(!status.is_success(), "{status}");
	assert!(state.store().dynamic("root").is_none(), "root was created");
}

/// A key confined before the password write of `dyna`, an administrator, gets
/// `404 no such dynamic account` and the hash stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_key_does_not_reset_an_administrator_password() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = admins_state(dir.path(), "manage:write", &["dyna"]);
	let (status, body) = held_text(
		&state,
		"PUT",
		"/api/v1/accounts/dyna/password",
		json!({ "password": password() }),
		|| confine(&state, dir.path(), DOMAIN),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert!(body.contains("no such dynamic account"), "{body}");
	let dyna = state.store().dynamic_account("dyna").expect("dyna");
	assert_eq!(dyna.password_hash, PRIOR);
}

/// A key confined before the delete of `dyna`, an administrator, gets 404 and
/// the account stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_key_does_not_delete_an_administrator() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = admins_state(dir.path(), "manage:write", &["dyna"]);
	let (status, body) = held_text(
		&state,
		"DELETE",
		"/api/v1/accounts/dyna?queue=discard",
		Value::Null,
		|| confine(&state, dir.path(), DOMAIN),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert!(
		state.store().dynamic_account("dyna").is_some(),
		"dyna is gone"
	);
}

/// A key confined before the create of `root`, an administrator, gets 404 and
/// no account `root` is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_key_does_not_create_an_administrator_over_v1() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = admins_state(dir.path(), "manage:write", &["dyna", "root"]);
	let (status, body) = held_text(
		&state,
		"POST",
		"/api/v1/accounts",
		json!({ "name": "root", "addresses": ["root@example.org"], "password": password() }),
		|| confine(&state, dir.path(), DOMAIN),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert!(state.store().dynamic("root").is_none(), "root was created");
}

/// A key confined while a `PATCH` that suspends `dyna`, an administrator, waits
/// at the lock gets `404 no such user` and the account stays enabled. The audit
/// line is not asserted: this harness keeps the answer, not the events, and the
/// refusal and the unchanged account are the check here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_key_does_not_suspend_an_administrator_over_scim_patch() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = admins_state(dir.path(), "scim", &["dyna"]);
	let payload = json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "active", "value": false}],
	});
	let (status, body) = held_text(&state, "PATCH", "/scim/v2/Users/dyna", payload, || {
		confine(&state, dir.path(), DOMAIN);
	})
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert!(body.contains("no such user"), "{body}");
	let dyna = state.store().dynamic_account("dyna").expect("dyna");
	assert!(!dyna.disabled, "dyna was suspended");
}

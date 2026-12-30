//! A credential is asked about again at the point a write is made: under the
//! account store's lock, after the body has arrived and any password has been
//! derived. The tests hold that lock, wait until the request is stopped at it,
//! change the key and let go.

use std::path::Path;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;

use super::super::base::test_state;
use super::*;
use crate::directory_store::DynamicAccount;

pub(super) const SECRET: &str = "held-commit-secret";
pub(super) const PRIOR: &str = "$argon2id$prior";
const PRIOR_QUOTA: u64 = 4096;
/// The secret the account holds before the write: the one a refused write
/// must leave in place.
const PRIOR_TOTP: &str = "JBSWY3DPEHPK3PXP";
/// The domain the account `dyna` holds its address in.
pub(super) const DOMAIN: &str = "example.org";

pub(super) fn state_with(dir: &Path, scope: &str) -> crate::api::ApiState {
	let state = test_state(dir, 0);
	state
		.store()
		.add(DynamicAccount {
			name: "dyna".to_string(),
			addresses: vec!["dyna@example.org".to_string()],
			password_hash: PRIOR.to_string(),
			quota_bytes: Some(PRIOR_QUOTA),
			..DynamicAccount::default()
		})
		.expect("add dyna");
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("key store");
	keys.add(crate::api::api_keys::ApiKey {
		label: "k".to_string(),
		hash: crate::api::api_keys::sha256_hash(SECRET),
		expires_at: None,
		ip_cidr: None,
		scopes: vec![scope.to_string()],
		grants: Vec::new(),
		domains: Vec::new(),
		account: None,
		auto_submitted: false,
		account_id: None,
	})
	.expect("add key");
	drop(keys);
	reload(&state, dir);
	state
}

fn reload(state: &crate::api::ApiState, dir: &Path) {
	let text = std::fs::read_to_string(dir.join("api_keys.toml")).expect("key file");
	state.api_keys().reload_from(&text).expect("reload keys");
}

fn revoke(state: &crate::api::ApiState, dir: &Path) {
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("key store");
	keys.remove("k").expect("remove key");
	reload(state, dir);
}

/// Rewrite the key so it is confined to `domain`, keeping the secret, the
/// scopes and everything else it declares.
pub(super) fn confine(state: &crate::api::ApiState, dir: &Path, domain: &str) {
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("key store");
	let mut key = keys
		.keys()
		.iter()
		.find(|key| key.label == "k")
		.expect("the key")
		.clone();
	keys.remove("k").expect("remove key");
	key.domains = vec![domain.to_string()];
	keys.add(key).expect("add key");
	drop(keys);
	reload(state, dir);
}

/// Wait until some thread is queued on the lock of the file at `lock`, as the
/// kernel lists it, or keeps asking for it with `try_acquire` (a polling waiter
/// never queues in the kernel).
pub(super) async fn until_waiting(lock: &Path) {
	use std::os::unix::fs::MetadataExt;
	let inode = format!(":{}", std::fs::metadata(lock).expect("lock file").ino());
	let refused_before = crate::storage::lock::refused::refused_attempts(lock);
	for _ in 0..18_000 {
		let locks = std::fs::read_to_string("/proc/locks").expect("/proc/locks");
		let queued = locks.lines().any(|line| {
			line.contains("->") && line.split_whitespace().any(|field| field.ends_with(&inode))
		});
		if queued || crate::storage::lock::refused::refused_attempts(lock) > refused_before {
			return;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	panic!("the request never reached the account store's lock");
}

/// Send `method` `path` with `payload`, hold it at the account store's lock,
/// run `change`, let it go; the status it answered.
pub(super) async fn held_request(
	state: &crate::api::ApiState,
	method: &str,
	path: &str,
	payload: Value,
	change: impl FnOnce(),
) -> StatusCode {
	let request = Request::builder()
		.method(method)
		.uri(path)
		.header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(payload.to_string()))
		.expect("request");
	held_at_the_lock(state, request, change).await
}

/// [`held_request`] for a request the caller has built.
pub(super) async fn held_at_the_lock(
	state: &crate::api::ApiState,
	request: Request<Body>,
	change: impl FnOnce(),
) -> StatusCode {
	held_answer(state, request, change).await.status()
}

/// The answer to a request held at the account store's lock: the lock is
/// taken first, the request runs until it waits at it, `change` runs and the
/// lock is let go.
pub(super) async fn held_answer(
	state: &crate::api::ApiState,
	request: Request<Body>,
	change: impl FnOnce(),
) -> axum::response::Response {
	let lock = crate::storage::locked::lock_path(state.store().store_path());
	let held = crate::storage::lock::FileLock::acquire(&lock).expect("hold the lock");
	let app = router(state.clone());
	// The request runs on a task of its own and keeps the caller's subscriber.
	let answer = tokio::spawn(
		async move { app.oneshot(request).await.expect("response") }.with_current_subscriber(),
	);
	until_waiting(&lock).await;
	change();
	drop(held);
	answer.await.expect("the request task")
}

pub(super) fn password() -> &'static str {
	crate::test_support::fixtures::second_password()
}

/// One write the tests drive: what it is called, the scope it needs, the
/// method and the path it uses and the body it carries.
type Write = (
	&'static str,
	&'static str,
	&'static str,
	&'static str,
	Value,
);

/// The writes of a request that wait for the account store's lock, with the
/// scope each needs and the account it is about.
fn writes() -> Vec<Write> {
	vec![
		(
			"password",
			"manage:write",
			"PUT",
			"/api/v1/accounts/dyna/password",
			json!({ "password": password() }),
		),
		(
			"create",
			"manage:write",
			"POST",
			"/api/v1/accounts",
			json!({ "name": "newbie", "addresses": ["newbie@example.org"], "password": password() }),
		),
		(
			"quota set",
			"manage:write",
			"PUT",
			"/api/v1/accounts/dyna/quota",
			json!({ "quota": "2G" }),
		),
		(
			"quota clear",
			"manage:write",
			"DELETE",
			"/api/v1/accounts/dyna/quota",
			Value::Null,
		),
		(
			"SCIM patch",
			"scim",
			"PATCH",
			"/scim/v2/Users/dyna",
			json!({
				"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				"Operations": [{"op": "replace", "path": "password", "value": password()}],
			}),
		),
		(
			"SCIM put",
			"scim",
			"PUT",
			"/scim/v2/Users/dyna",
			json!({
				"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
				"userName": "dyna",
				"active": false,
				"emails": [{"value": "dyna@example.org"}],
				"password": password(),
			}),
		),
		(
			"SCIM create",
			"scim",
			"POST",
			"/scim/v2/Users",
			json!({
				"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
				"userName": "newbie",
				"active": true,
				"emails": [{"value": "newbie@example.org"}],
				"password": password(),
			}),
		),
	]
}

/// The SCIM writes that change the password of the account: a `PUT` and a
/// `PATCH`, as [`writes`] holds them.
fn scim_password_writes() -> Vec<Write> {
	writes()
		.into_iter()
		.filter(|(_, scope, method, _, _)| *scope == "scim" && *method != "POST")
		.collect()
}

/// The state of the writes that must not reach an administrator: the key `k`
/// with the scope they need, the account `dyna` and `dyna` an administrator
/// of the panel.
fn admin_state(dir: &Path, scope: &str) -> crate::api::ApiState {
	let state = state_with(dir, scope).with_admins(vec!["dyna".to_string()]);
	assert!(state.is_admin("dyna"), "dyna is an administrator");
	state
}

fn unchanged(state: &crate::api::ApiState) -> bool {
	let dyna = state.store().dynamic_account("dyna").expect("dyna");
	dyna.password_hash == PRIOR
		&& !dyna.disabled
		&& dyna.quota_bytes == Some(PRIOR_QUOTA)
		&& state.store().dynamic("newbie").is_none()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_revoked_before_the_write_stops_it() {
	// Every write is tried before judging, so a failure names all that went on.
	let mut went_on = Vec::new();
	for (name, scope, method, path, payload) in writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = state_with(dir.path(), scope);
		let status =
			held_request(&state, method, path, payload, || revoke(&state, dir.path())).await;
		if status.is_success() || !unchanged(&state) {
			went_on.push(format!("{name}: {status}"));
		}
	}
	assert!(went_on.is_empty(), "writes that went on: {went_on:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_left_alone_writes_after_waiting_for_the_lock() {
	for (name, scope, method, path, payload) in writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = state_with(dir.path(), scope);
		let status = held_request(&state, method, path, payload, || {}).await;
		assert!(status.is_success(), "{name}: {status}");
		assert!(!unchanged(&state), "{name}: it was written");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_confined_before_the_write_does_not_reach_an_administrator() {
	for (name, _scope, method, path, payload) in scim_password_writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = admin_state(dir.path(), "scim");
		let status = held_request(&state, method, path, payload, || {
			confine(&state, dir.path(), DOMAIN);
		})
		.await;
		assert!(!status.is_success(), "{name}: {status}");
		assert!(unchanged(&state), "{name}: it was written");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unrestricted_key_still_writes_an_administrator() {
	for (name, _scope, method, path, payload) in scim_password_writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = admin_state(dir.path(), "scim");
		let status = held_request(&state, method, path, payload, || {}).await;
		assert!(status.is_success(), "{name}: {status}");
		assert!(!unchanged(&state), "{name}: it was not written");
	}
}

/// The writes of the account's second factor: `POST` enrolls a secret of its
/// own, `DELETE` takes the one the account holds away.
fn totp_writes() -> Vec<(&'static str, &'static str)> {
	vec![("totp enroll", "POST"), ("totp disable", "DELETE")]
}

/// The state of the second factor's writes: the key `k` with the scope the
/// route asks for, and `dyna` holding a secret of its own.
fn totp_state(dir: &Path) -> crate::api::ApiState {
	let state = state_with(dir, "manage:write");
	with_totp(&state);
	state
}

/// [`totp_state`] whose `dyna` administers the panel.
fn admin_totp_state(dir: &Path) -> crate::api::ApiState {
	let state = admin_state(dir, "manage:write");
	with_totp(&state);
	state
}

/// Give `dyna` a secret of its own, so a write that must not happen is seen
/// not to have happened.
fn with_totp(state: &crate::api::ApiState) {
	state
		.store()
		.set_totp("dyna", Some(PRIOR_TOTP.to_string()))
		.expect("the secret");
}

/// The secret the account holds, as it is stored.
fn totp(state: &crate::api::ApiState) -> Option<String> {
	state
		.store()
		.dynamic_account("dyna")
		.expect("dyna")
		.totp_secret
}

/// A write of the second factor held at the account store's lock: the status
/// it answered and the body it carried.
async fn held_totp_request(
	state: &crate::api::ApiState,
	method: &str,
	change: impl FnOnce(),
) -> (StatusCode, String) {
	let request = Request::builder()
		.method(method)
		.uri("/api/v1/accounts/dyna/totp")
		.header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
		.body(Body::empty())
		.expect("request");
	let response = held_answer(state, request, change).await;
	let status = response.status();
	let body = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	(status, String::from_utf8_lossy(&body).into_owned())
}

/// The answer to a refused write carries no secret: neither a new one nor
/// the one the account holds.
fn assert_no_secret(body: &str, name: &str) {
	let answer: Value = serde_json::from_str(body).expect("json body");
	assert!(
		answer.get("secret").is_none(),
		"{name}: the body carries a secret"
	);
	assert!(
		answer.get("otpauth_uri").is_none(),
		"{name}: the body carries a secret"
	);
	assert!(
		!body.contains(PRIOR_TOTP),
		"{name}: the body carries the secret"
	);
}

/// A key revoked while the write waits for the lock leaves the second factor
/// as it was, and the answer carries no secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_revoked_before_the_write_leaves_the_totp_secret_alone() {
	for (name, method) in totp_writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = totp_state(dir.path());
		let (status, body) = held_totp_request(&state, method, || revoke(&state, dir.path())).await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {status}");
		assert_eq!(
			totp(&state).as_deref(),
			Some(PRIOR_TOTP),
			"{name}: it was written"
		);
		assert_no_secret(&body, name);
	}
}

/// The second factor of an administrator is changed only by an unrestricted
/// key: one that is confined to a domain while the write waits is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_confined_before_the_write_does_not_reach_an_administrator_totp() {
	for (name, method) in totp_writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = admin_totp_state(dir.path());
		let (status, body) = held_totp_request(&state, method, || {
			confine(&state, dir.path(), DOMAIN);
		})
		.await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {status}");
		assert_eq!(
			totp(&state).as_deref(),
			Some(PRIOR_TOTP),
			"{name}: it was written"
		);
		assert_no_secret(&body, name);
	}
}

/// A key left alone writes the second factor once the lock is let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_left_alone_writes_the_totp_secret_after_waiting_for_the_lock() {
	for (name, method) in totp_writes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let state = totp_state(dir.path());
		let (status, body) = held_totp_request(&state, method, || {}).await;
		assert_eq!(status, StatusCode::OK, "{name}: {status}");
		let answer: Value = serde_json::from_str(&body).expect("json body");
		if method == "POST" {
			let secret = answer["secret"].as_str().expect("the secret");
			assert_eq!(
				totp(&state).as_deref(),
				Some(secret),
				"{name}: it was not written"
			);
		} else {
			assert!(totp(&state).is_none(), "{name}: it was not written");
		}
	}
}

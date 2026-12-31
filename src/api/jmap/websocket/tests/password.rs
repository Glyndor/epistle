//! A password change ends an OAuth socket of the account, on the next frame,
//! on the next ping and in a refusal of a frame that was never JSON. The
//! token carries the credential mark of the password it was issued under, so
//! the change makes the socket's credential stop holding.

use super::super::bounds::CREDENTIAL_REASON;
use super::super::credential_refusal;
use crate::api::ApiState;
use crate::api::oauth::AuthzServer;
use crate::api::tests::base::test_state;
use crate::api::tests::jmap_ws::revoke::Client;
use crate::directory_store::DynamicAccount;
use crate::smtp::auth::hash_password;
use crate::test_support::fixtures;
use base64::Engine;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// A state with the dynamic account `bob` and an OAuth access token of `bob`
/// issued under her current password.
fn bob_state(dir: &std::path::Path) -> (ApiState, String) {
	let rng = ring::rand::SystemRandom::new();
	let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
	let authz = AuthzServer::new(
		&base64::engine::general_purpose::STANDARD.encode(key.as_ref()),
		"issuer",
		"audience",
	)
	.unwrap();
	let state = test_state(dir, 0).with_authz(authz);
	state
		.store()
		.add(DynamicAccount {
			credential_generation: 0,
			password_changed_at: None,
			rules: Default::default(),
			id: None,
			reset: None,
			rehashed: None,
			send: None,
			receive: None,
			display_name: None,
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash_password(&fixtures::fresh_secret()).expect("hash"),
			scram: None,
			totp_secret: None,
			disabled: false,
			quota_bytes: None,
			allowed_protocols: None,
			forward: Vec::new(),
			catch_all: Vec::new(),
			save_sent: None,
		})
		.expect("add bob");
	let mark = state
		.store()
		.handle()
		.current()
		.credential_mark("bob")
		.expect("bob holds a mark");
	let aid = state
		.store()
		.account_id("bob")
		.expect("bob holds an id")
		.to_string();
	let handle = state.store().handle();
	let state = state.with_directory(handle);
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs();
	let token = crate::jwt::sign(
		&json!({
			"sub": "bob", "iss": "issuer", "aud": "audience", "scope": "read",
			"iat": now, "exp": now + 300, "cg": mark.to_string(), "aid": aid,
			"jti": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]),
		}),
		crate::jwt::Algorithm::Es256,
		key.as_ref(),
	)
	.unwrap();
	(state, token)
}

/// Change the password of `bob` after her socket opened.
fn change_password(state: &ApiState) {
	let hash = hash_password(&fixtures::fresh_secret()).expect("hash");
	state
		.store()
		.set_password_hash("bob", hash, None)
		.expect("change password");
}

/// A close frame with code 1008 (policy violation) and the credential reason.
fn assert_policy_close(frame: (u8, Vec<u8>)) {
	let (opcode, payload) = frame;
	assert_eq!(opcode, 8, "expected a close frame");
	assert_eq!(payload.get(..2), Some(&1008u16.to_be_bytes()[..]));
	assert_eq!(&payload[2..], CREDENTIAL_REASON.as_bytes());
}

#[tokio::test]
async fn a_request_after_a_password_change_is_refused_and_the_socket_is_closed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, token) = bob_state(dir.path());
	let mut client = Client::open(state.clone(), &token).await;
	change_password(&state);

	client
		.send(&json!({
			"@type": "Request",
			"id": "r2",
			"using": ["urn:ietf:params:jmap:core"],
			"methodCalls": [["Core/echo", {}, "c1"]],
		}))
		.await;
	let reply = client.next_json().await;
	assert_eq!(reply["@type"], "RequestError");
	assert_eq!(reply["requestId"], "r2");
	assert_eq!(reply["status"], 403);
	assert_policy_close(client.next().await);
}

#[tokio::test]
async fn a_ping_after_a_password_change_closes_the_socket_well_before_the_tick() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, token) = bob_state(dir.path());
	let mut client = Client::open(state.clone(), &token).await;
	change_password(&state);

	client.send_frame(0x9, b"").await;
	let started = Instant::now();
	let frame = loop {
		let frame = client.next_within(Duration::from_secs(10)).await;
		if frame.0 != 10 {
			break frame;
		}
	};
	assert!(started.elapsed() < Duration::from_secs(10));
	assert_policy_close(frame);
}

#[tokio::test]
async fn a_binary_frame_after_a_password_change_is_refused_without_a_request_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, token) = bob_state(dir.path());
	let mut client = Client::open(state.clone(), &token).await;
	change_password(&state);

	client.send_frame(0x2, b"\x00\x01\x02").await;
	let reply = client.next_json().await;
	assert_eq!(reply["@type"], "RequestError");
	assert_eq!(reply["status"], 403);
	assert_eq!(reply["type"], "urn:ietf:params:jmap:error:forbidden");
	assert!(reply.get("requestId").is_none(), "{reply}");
	assert_policy_close(client.next().await);
}

#[test]
fn a_refusal_echoes_the_request_id_of_a_request_frame_only() {
	let frame = r#"{"@type":"Request","id":"r1","methodCalls":[]}"#;
	let reply: Value = serde_json::from_str(&credential_refusal(frame)).expect("json");
	assert_eq!(reply["requestId"], "r1");
	assert_eq!(reply["status"], 403);
}

#[test]
fn a_refusal_of_a_request_without_an_id_carries_no_request_id() {
	let reply: Value =
		serde_json::from_str(&credential_refusal(r#"{"@type":"Request"}"#)).expect("json");
	assert_eq!(reply["status"], 403);
	assert!(reply.get("requestId").is_none(), "{reply}");
}

#[test]
fn a_refusal_of_a_frame_that_is_not_json_carries_no_request_id() {
	let reply: Value = serde_json::from_str(&credential_refusal("not json")).expect("json");
	assert_eq!(reply["status"], 403);
	assert!(reply.get("requestId").is_none(), "{reply}");
}

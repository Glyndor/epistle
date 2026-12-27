//! The delivery `url` and `expires` of a PushSubscription (RFC 8620 §7.2) are
//! checked when a subscription is created or updated: the `url` must be an
//! absolute `https` URL without embedded credentials, and is immutable, and
//! `expires` must be a UTCDate. `keys` must be an object of strings, and a
//! stored subscription holds at most 4 KiB.

use super::jmap_push::{ANN, call, create, push_state, visible};
use serde_json::{Value, json};

#[tokio::test]
async fn a_delivery_url_that_is_not_https_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = push_state(dir.path());
	for url in [
		"http://push.example/p",
		"ftp://push.example/p",
		"https://user:pw@push.example/p",
		"not a url",
	] {
		let reply = call(
			&app,
			ANN,
			"PushSubscription/set",
			json!({ "create": { "s": { "deviceClientId": "d", "url": url } } }),
		)
		.await;
		let error = &reply[1]["notCreated"]["s"];
		assert_eq!(error["type"], "invalidProperties", "{url}: {reply}");
		assert_eq!(error["properties"], json!(["url"]), "{url}: {reply}");
	}
	assert!(visible(&app, ANN, Value::Null).await.0.is_empty());

	// `url` is immutable (RFC 8620 §7.2), so an update cannot swap a checked
	// https URL for an unchecked one either.
	let id = create(&app, ANN, "https://push.example/p").await;
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "update": { (id.clone()): { "url": "http://push.example/p" } } }),
	)
	.await;
	assert_eq!(
		reply[1]["notUpdated"][&id]["type"], "invalidProperties",
		"{reply}"
	);
	// `get` never returns `url` (RFC 8620 §7.2.1); the subscription is still
	// there, unchanged in what it does return.
	let got = call(&app, ANN, "PushSubscription/get", json!({ "ids": [id] })).await;
	assert_eq!(got[1]["list"][0]["deviceClientId"], "d", "{got}");
	assert!(got[1]["list"][0].get("url").is_none(), "{got}");
}

#[tokio::test]
async fn expires_must_be_a_utc_date() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = push_state(dir.path());
	for expires in [json!("tomorrow"), json!("2030-02-30T00:00:00Z"), json!(1)] {
		let reply = call(
			&app,
			ANN,
			"PushSubscription/set",
			json!({ "create": { "s": {
				"deviceClientId": "d", "url": "https://push.example/p", "expires": expires,
			} } }),
		)
		.await;
		let error = &reply[1]["notCreated"]["s"];
		assert_eq!(error["type"], "invalidProperties", "{expires}: {reply}");
		assert_eq!(
			error["properties"],
			json!(["expires"]),
			"{expires}: {reply}"
		);
	}
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "create": { "s": {
			"deviceClientId": "d", "url": "https://push.example/p",
			"expires": "2030-01-01T00:00:00Z",
		} } }),
	)
	.await;
	let id = reply[1]["created"]["s"]["id"]
		.as_str()
		.expect("created")
		.to_string();
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "update": { (id.clone()): { "expires": "soon" } } }),
	)
	.await;
	assert_eq!(
		reply[1]["notUpdated"][&id]["type"], "invalidProperties",
		"{reply}"
	);
	assert_eq!(
		reply[1]["notUpdated"][&id]["properties"],
		json!(["expires"]),
		"{reply}"
	);
}

#[tokio::test]
async fn keys_are_strings_and_a_subscription_holds_at_most_4_kib() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = push_state(dir.path());
	let subscription = |keys: Value| {
		json!({ "create": { "s": {
			"deviceClientId": "d", "url": "https://push.example/p", "keys": keys,
		} } })
	};

	// A megabyte of key material is refused, and the answer names the limit.
	let big = "k".repeat(1024 * 1024);
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		subscription(json!({ "auth": big })),
	)
	.await;
	let error = &reply[1]["notCreated"]["s"];
	assert_eq!(error["type"], "tooLarge", "{reply}");
	assert!(
		error["description"]
			.as_str()
			.is_some_and(|text| text.contains("4096")),
		"{reply}"
	);
	assert!(visible(&app, ANN, Value::Null).await.0.is_empty());

	// `keys` is an object of strings (RFC 8620 §7.2).
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		subscription(json!({ "auth": 5 })),
	)
	.await;
	assert_eq!(
		reply[1]["notCreated"]["s"]["properties"],
		json!(["keys"]),
		"{reply}"
	);
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		subscription(json!(["auth"])),
	)
	.await;
	assert_eq!(
		reply[1]["notCreated"]["s"]["properties"],
		json!(["keys"]),
		"{reply}"
	);

	// The ordinary subscription is still created, and its update too.
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		subscription(json!({ "p256dh": "public-key", "auth": "auth-secret" })),
	)
	.await;
	let id = reply[1]["created"]["s"]["id"]
		.as_str()
		.expect("created")
		.to_string();
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "update": { (id.clone()): { "types": ["Email"] } } }),
	)
	.await;
	assert_eq!(reply[1]["updated"][&id], Value::Null, "{reply}");

	// An update that grows the stored object past the limit changes nothing.
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "update": { (id.clone()): { "types": ["x".repeat(8192)] } } }),
	)
	.await;
	assert_eq!(reply[1]["notUpdated"][&id]["type"], "tooLarge", "{reply}");
	assert_eq!(visible(&app, ANN, json!([id])).await.0.len(), 1);
}

/// The bytes a stored subscription takes when its `keys.auth` holds `auth` bytes:
/// the id is given as a v7 identifier would be, which has the length of a nil one.
fn stored_bytes(auth: usize) -> usize {
	serde_json::to_vec(&json!({
		"deviceClientId": "d",
		"url": "https://push.example/p",
		"keys": { "auth": "k".repeat(auth) },
		"id": uuid::Uuid::nil().to_string(),
		"verificationCode": null,
	}))
	.expect("json")
	.len()
}

#[tokio::test]
async fn a_subscription_of_exactly_4_kib_is_kept_and_one_byte_more_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = push_state(dir.path());
	let create_with = |auth: usize| {
		json!({ "create": { "s": {
			"deviceClientId": "d", "url": "https://push.example/p",
			"keys": { "auth": "k".repeat(auth) },
		} } })
	};
	let fits = 4096 - stored_bytes(0);
	assert_eq!(
		stored_bytes(fits),
		4096,
		"the probe measures the stored object"
	);

	let reply = call(&app, ANN, "PushSubscription/set", create_with(fits)).await;
	assert!(
		reply[1]["created"]["s"]["id"].is_string(),
		"4096 bytes is kept: {reply}"
	);
	let reply = call(&app, ANN, "PushSubscription/set", create_with(fits + 1)).await;
	assert_eq!(reply[1]["notCreated"]["s"]["type"], "tooLarge", "{reply}");
}

#[tokio::test]
async fn an_update_past_the_limit_leaves_the_stored_verification_code_as_it_was() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = push_state(dir.path());
	let id = create(&app, ANN, "https://push.example/p").await;
	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "update": { (id.clone()): { "verificationCode": "old" } } }),
	)
	.await;
	assert_eq!(reply[1]["updated"][&id], Value::Null, "{reply}");

	let reply = call(
		&app,
		ANN,
		"PushSubscription/set",
		json!({ "update": { (id.clone()): { "verificationCode": "x".repeat(8192) } } }),
	)
	.await;
	assert_eq!(reply[1]["notUpdated"][&id]["type"], "tooLarge", "{reply}");

	let got = call(&app, ANN, "PushSubscription/get", json!({ "ids": [id] })).await;
	assert_eq!(got[1]["list"][0]["verificationCode"], "old", "{got}");
}

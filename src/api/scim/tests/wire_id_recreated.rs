//! A request aimed at an identifier does not reach the account that took the
//! name afterwards, and an `{id}` that does not resolve answers the same
//! whatever the reason.
//!
//! A second handle on the same files removes `alice` and makes her again the
//! way a command run beside the server does: the file changes and the
//! server's copy does not, so the request reads the first `alice` and writes
//! over the second. The order is fixed without any waiting.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::api::ApiState;
use crate::directory_store::AccountStore;

use super::base::app;
use super::tenants::{account, call, tenant_key, tenants, unconfined_key};

/// A name with the shape of an identifier, as an account made before such
/// names were refused has it.
const LEGACY: &str = "01890f3a-0000-7000-8000-000000000002";

/// A second handle on the files of the server.
fn beside_the_server(dir: &Path) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["a.test".to_string(), "b.test".to_string()],
		HashMap::new(),
		Vec::new(),
	)
	.expect("second handle")
}

/// A server whose `alice` was removed and made again beside it.
struct Recreated {
	dir: tempfile::TempDir,
	state: ApiState,
	store: Arc<AccountStore>,
	/// The identifier of the `alice` the server knows, which is retired.
	first: String,
	/// The identifier of the `alice` the file holds.
	second: String,
}

fn recreated() -> Recreated {
	let (dir, state, store) = tenants();
	let first = store
		.account_id("alice")
		.expect("alice holds an identifier")
		.to_string();
	let other = beside_the_server(dir.path());
	other.remove("alice").expect("remove alice");
	other
		.add(account("alice", &["alice@a.test"]))
		.expect("make alice again");
	let second = other
		.account_id("alice")
		.expect("the new alice holds an identifier")
		.to_string();
	assert_ne!(first, second, "the new account has another identifier");
	assert_eq!(
		store.account_id("alice").map(|id| id.to_string()),
		Some(first.clone()),
		"the server's copy is old"
	);
	Recreated {
		dir,
		state,
		store,
		first,
		second,
	}
}

impl Recreated {
	/// The account file as it is on disk.
	fn file(&self) -> String {
		std::fs::read_to_string(self.store.store_path()).expect("account file")
	}

	/// Send `method` on the retired identifier of `alice` and require that
	/// the answer is the plain `404` and that the account of the file, which
	/// is the second one, is as it was.
	async fn aimed_at_the_first(&self, method: &str, body: Option<Value>) {
		let before = self.file();
		let (status, answer) = call(
			&app(self.state.clone()),
			method,
			&format!("/scim/v2/Users/{}", self.first),
			unconfined_key(),
			body.as_ref(),
		)
		.await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {answer}");
		assert_eq!(answer["detail"], "no such user", "{method}");
		assert!(self.file() == before, "{method} changed the account file");
		let now = beside_the_server(self.dir.path());
		assert_eq!(
			now.account_id("alice").map(|id| id.to_string()),
			Some(self.second.clone()),
			"{method}: the account that holds the name"
		);
	}
}

#[tokio::test]
async fn a_patch_aimed_at_a_retired_identifier_leaves_the_account_that_took_the_name() {
	let world = recreated();
	let patch = json!({"Operations": [
		{"op": "replace", "path": "password", "value": "Correct-Horse-Battery-9"},
		{"op": "replace", "path": "active", "value": false},
	]});
	world.aimed_at_the_first("PATCH", Some(patch)).await;
}

#[tokio::test]
async fn a_put_aimed_at_a_retired_identifier_leaves_the_account_that_took_the_name() {
	let world = recreated();
	let put = json!({
		"userName": "alice",
		"active": false,
		"emails": [{"value": "alice@a.test"}],
		"password": "Correct-Horse-Battery-9",
	});
	world.aimed_at_the_first("PUT", Some(put)).await;
}

#[tokio::test]
async fn a_delete_aimed_at_a_retired_identifier_leaves_the_account_that_took_the_name() {
	let world = recreated();
	world.aimed_at_the_first("DELETE", None).await;
}

#[tokio::test]
async fn a_name_shaped_like_an_identifier_is_found_by_its_name() {
	let (_dir, state, store) = tenants();
	store
		.add(account(LEGACY, &["legacy@a.test"]))
		.expect("add the account");
	let own = store
		.account_id(LEGACY)
		.expect("the account holds an identifier")
		.to_string();
	assert_ne!(own, LEGACY);

	let (status, body) = call(
		&app(state),
		"GET",
		&format!("/scim/v2/Users/{LEGACY}"),
		unconfined_key(),
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["userName"], LEGACY);
	assert_eq!(body["id"], own.as_str());
}

#[tokio::test]
async fn an_identifier_in_capitals_finds_its_account() {
	let (_dir, state, store) = tenants();
	let id = store
		.account_id("alice")
		.expect("alice holds an identifier")
		.to_string();
	let (status, body) = call(
		&app(state),
		"GET",
		&format!("/scim/v2/Users/{}", id.to_uppercase()),
		unconfined_key(),
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["userName"], "alice");
	assert_eq!(body["id"], id.as_str());
}

#[tokio::test]
async fn an_account_out_of_scope_answers_like_an_identifier_nobody_holds() {
	let (_dir, state, store) = tenants();
	let carol = store
		.account_id("carol")
		.expect("carol holds an identifier")
		.to_string();
	let nobody = uuid::Uuid::now_v7().to_string();
	let app = app(state);

	let (status_out, out_of_scope) = call(
		&app,
		"GET",
		&format!("/scim/v2/Users/{carol}"),
		tenant_key(),
		None,
	)
	.await;
	let (status_none, unknown) = call(
		&app,
		"GET",
		&format!("/scim/v2/Users/{nobody}"),
		tenant_key(),
		None,
	)
	.await;

	assert_eq!(status_out, StatusCode::NOT_FOUND, "{out_of_scope}");
	assert_eq!(status_none, StatusCode::NOT_FOUND, "{unknown}");
	assert_eq!(out_of_scope, unknown);
	assert!(
		!out_of_scope.to_string().contains("carol"),
		"the answer names the account: {out_of_scope}"
	);
}

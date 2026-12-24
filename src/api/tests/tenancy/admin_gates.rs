//! The administrator gates of the SCIM routes, and the case of `[api] admins`
//! names. A confined SCIM key may not delete, suspend, re-address or create
//! around an administrator, and a name that folds to an administrator's is
//! refused as that administrator's name.

use axum::http::StatusCode;
use serde_json::json;

use super::base::{TOKEN, request_with_body};
use super::fixtures::{account, tenant_key, world};
use super::isolation_accounts::{admin_world, admin_world_with, scim_key};
use crate::api::ApiState;
use crate::test_support::fixtures;

/// The refusal an administrator's account gets from a SCIM key that is not
/// unrestricted (`lookup_in_scope`, `src/api/scim/users/mod.rs:159`).
const REFUSED: &str = "an administrator account is changed only by an unrestricted key";

/// The refusal a name held by an administrator gets on create
/// (`require_name_available`, `src/api/scim/users/mod.rs:234`).
const NOT_AVAILABLE: &str = "userName is not available";

/// `DELETE /scim/v2/Users/root` by a confined key: the administrator is named
/// with the same refusal as the management route, and it is kept.
#[tokio::test]
async fn a_confined_scim_key_does_not_delete_an_administrator() {
	let (world, app) = admin_world();
	world
		.store
		.add(account("root", "root@a.test"))
		.expect("root");
	let (status, answer) = request_with_body(
		&app,
		"DELETE",
		"/scim/v2/Users/root",
		Some(scim_key()),
		None,
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert!(answer.to_string().contains(REFUSED), "{answer}");
	let kept = world.store.dynamic("root").expect("root stays");
	assert_eq!(kept.addresses, vec!["root@a.test".to_string()]);
}

/// `PUT /scim/v2/Users/alice` with `active: false` and other addresses by a
/// confined key: refused before anything is written, so `alice` stays active
/// with the addresses she had.
#[tokio::test]
async fn a_confined_scim_key_does_not_suspend_or_readdress_an_administrator() {
	let (world, app) = admin_world();
	let before = world.store.dynamic("alice").expect("alice");
	let body = json!({
		"userName": "alice",
		"active": false,
		"emails": [{"value": "elsewhere@a.test", "primary": true}],
	});
	let (status, answer) = request_with_body(
		&app,
		"PUT",
		"/scim/v2/Users/alice",
		Some(scim_key()),
		Some(body),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert!(answer.to_string().contains(REFUSED), "{answer}");
	let after = world.store.dynamic("alice").expect("alice stays");
	assert!(!after.disabled, "alice was suspended");
	assert_eq!(after.addresses, before.addresses);
}

/// `POST /scim/v2/Users` with `" Root "` while `root` is an administrator: the
/// name folds to `root`, is refused as not available, and the existing
/// account is untouched.
#[tokio::test]
async fn a_confined_scim_key_cannot_create_a_name_that_folds_to_an_administrator() {
	let (world, app) = admin_world();
	world
		.store
		.add(account("root", "root@a.test"))
		.expect("root");
	let before = world.store.dynamic("root").expect("root");
	let body = json!({
		"userName": " Root ",
		"active": true,
		"emails": [{"value": "newroot@a.test"}],
	});
	let (status, answer) =
		request_with_body(&app, "POST", "/scim/v2/Users", Some(scim_key()), Some(body)).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
	assert!(answer.to_string().contains(NOT_AVAILABLE), "{answer}");
	let after = world.store.dynamic("root").expect("root stays");
	assert_eq!(after.addresses, before.addresses);
	assert_eq!(after.password_hash, before.password_hash);
}

/// The API folds a name it is given: `Alice` while `alice` exists is refused,
/// and no account named `Alice` is stored. Local accounts are the file
/// backend; SQL and LDAP names are not folded (see the next test).
#[tokio::test]
async fn the_api_does_not_store_a_capitalised_duplicate_of_an_existing_account() {
	let (world, app) = admin_world();
	let (status, answer) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(json!({
			"name": "Alice",
			"addresses": ["alice-two@a.test"],
			"password": fixtures::password(),
		})),
	)
	.await;
	assert!(!status.is_success(), "{status} {answer}");
	assert!(world.store.dynamic("Alice").is_none());
}

/// A state whose `[api] admins` is the given list, as `admin_world_with` builds
/// it, returned so the comparison can be read off it directly.
fn state_with_admins(admins: Vec<String>) -> (super::fixtures::World, ApiState) {
	let world = world();
	let dir = world.state.data_dir().to_path_buf();
	let state = ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.clone(),
		vec!["a.test".to_string(), "b.test".to_string()],
		world.store.clone(),
		crate::storage::FsSpool::open(&dir).expect("spool"),
	)
	.with_directory(world.store.handle())
	.with_admins(admins);
	(world, state)
}

/// SQL and LDAP names are loaded as written, so an external account `Alice`
/// can sit beside a local `alice`. An `[api] admins = ["alice"]` names the
/// local account only: `Alice` must not become an administrator. Expected red
/// while `ApiState::is_admin` lower-cases the name it is given.
#[tokio::test]
async fn an_external_name_in_capitals_is_not_the_administrator_named_in_lowercase() {
	let (_world, state) = state_with_admins(vec!["alice".to_string()]);
	assert!(state.is_admin("alice"));
	assert!(!state.is_admin("Alice"));
}

/// The grant follows the spelling of the entry, and the protection folds both
/// sides. Each row is `(entry, account name, granted)`; every row is protected.
#[tokio::test]
async fn the_grant_follows_the_entry_spelling_and_the_protection_folds_both_sides() {
	let rows = [
		("Ops", "ops", true),
		("alice", "Alice", false),
		("Alice", "Alice", true),
		("Alice", "alice", true),
	];
	for (entry, account, granted) in rows {
		let (_world, state) = state_with_admins(vec![entry.to_string()]);
		assert_eq!(
			state.is_admin(account),
			granted,
			"entry {entry:?}, account {account:?}"
		);
		assert!(
			state.is_protected_admin(account),
			"entry {entry:?}, account {account:?}"
		);
	}
	let (_world, state) = state_with_admins(vec!["alice".to_string()]);
	assert!(state.is_protected_admin("ALICE"));
}

/// A list set on a state another clone shares still applies to the clone it
/// was set on (it used to be dropped silently by `Arc::get_mut`).
#[tokio::test]
async fn a_list_set_on_a_shared_state_applies_to_the_configured_clone() {
	let (_world, state) = state_with_admins(Vec::new());
	let kept = state.clone().with_admins(vec!["alice".to_string()]);
	assert!(kept.is_protected_admin("alice"));
	assert!(kept.is_admin("alice"));
}

/// The grant compares verbatim, so a leading space is not the administrator
/// `alice`; the protection folds with the directory's trim, so it is protected.
#[tokio::test]
async fn a_leading_space_is_not_granted_and_is_protected() {
	let (_world, state) = state_with_admins(vec!["alice".to_string()]);
	assert!(!state.is_admin(" alice"));
	assert!(state.is_protected_admin(" alice"));
}

/// The same for a trailing NBSP: Rust's `trim` strips it, the directory's
/// `account_name` too, so the protection folds it; the grant does not.
#[tokio::test]
async fn a_trailing_nbsp_is_not_granted_and_is_protected() {
	let (_world, state) = state_with_admins(vec!["alice".to_string()]);
	assert!(!state.is_admin("alice\u{00A0}"));
	assert!(state.is_protected_admin("alice\u{00A0}"));
}

/// The spellings a client may send for the administrator `k`, as the path
/// segment (percent-encoded). None of them is the account `k` exactly.
const SPELLINGS: [(&str, &str); 4] = [
	("kelvin sign", "%E2%84%AA"),
	("upper case", "K"),
	("leading space", "%20k"),
	("trailing nbsp", "k%C2%A0"),
];

/// Administrator `k` in tenant a, with a confined key.
fn admin_k_world() -> (super::fixtures::World, axum::Router) {
	let (world, app) = admin_world_with(vec!["k".to_string()]);
	world.store.add(account("k", "k@a.test")).expect("k");
	(world, app)
}

/// Every SCIM write a confined key sends under each spelling is refused, and
/// `k` is untouched.
#[tokio::test]
async fn scim_writes_under_other_spellings_do_not_touch_the_administrator() {
	let (world, app) = admin_k_world();
	let before = world.store.dynamic("k").expect("k");
	let patch = json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "password", "value": fixtures::password()}],
	});
	let put = json!({
		"userName": "k",
		"active": false,
		"emails": [{"value": "k@a.test"}],
	});
	for (spelling, encoded) in SPELLINGS {
		let path = format!("/scim/v2/Users/{encoded}");
		for (method, body) in [
			("PATCH", Some(patch.clone())),
			("PUT", Some(put.clone())),
			("DELETE", None),
		] {
			let (status, answer) =
				request_with_body(&app, method, &path, Some(scim_key()), body).await;
			assert!(
				!status.is_success(),
				"{method} {spelling}: {status} {answer}"
			);
			let now = world.store.dynamic("k").expect("k stays");
			assert_eq!(
				now.password_hash, before.password_hash,
				"{method} {spelling}"
			);
			assert_eq!(now.disabled, before.disabled, "{method} {spelling}");
			assert_eq!(now.addresses, before.addresses, "{method} {spelling}");
		}
	}
}

/// Every v1 account write a confined key sends under each spelling is refused,
/// and `k` is untouched.
#[tokio::test]
async fn v1_writes_under_other_spellings_do_not_touch_the_administrator() {
	let (world, app) = admin_k_world();
	let before = world.store.dynamic("k").expect("k");
	for (spelling, encoded) in SPELLINGS {
		let base = format!("/api/v1/accounts/{encoded}");
		let cases = [
			(
				"PUT",
				format!("{base}/password"),
				Some(json!({"password": fixtures::password()})),
			),
			("POST", format!("{base}/disable"), None),
			("DELETE", format!("{base}?queue=discard"), None),
		];
		for (method, path, body) in cases {
			let (status, answer) =
				request_with_body(&app, method, &path, Some(tenant_key()), body).await;
			assert!(
				!status.is_success(),
				"{method} {spelling}: {status} {answer}"
			);
			let now = world.store.dynamic("k").expect("k stays");
			assert_eq!(
				now.password_hash, before.password_hash,
				"{method} {spelling}"
			);
			assert_eq!(now.disabled, before.disabled, "{method} {spelling}");
			assert_eq!(now.addresses, before.addresses, "{method} {spelling}");
		}
	}
}

/// Empty entries and whitespace-only entries are dropped; `alice` beside them
/// is still granted and protected, and the empty name is neither.
#[tokio::test]
async fn empty_entries_are_dropped_and_grant_nothing() {
	let (_world, state) =
		state_with_admins(vec![String::new(), "   ".to_string(), "alice".to_string()]);
	assert!(!state.is_admin(""));
	assert!(!state.is_protected_admin(""));
	assert!(state.is_admin("alice"));
	assert!(state.is_protected_admin("alice"));
}

/// An entry written with spaces around it grants the name it names, and the
/// protection of that name holds too.
#[tokio::test]
async fn an_entry_written_with_spaces_grants_the_name_it_names() {
	let (_world, state) = state_with_admins(vec![" root ".to_string()]);
	assert!(state.is_admin("root"));
	assert!(state.is_protected_admin("root"));
}

/// An entry that is an address is granted verbatim and in its folded form, and
/// grants no other name.
#[tokio::test]
async fn an_address_entry_is_granted_verbatim_and_folded_only() {
	let (_world, state) = state_with_admins(vec!["Ops@Example.org".to_string()]);
	assert!(state.is_admin("Ops@Example.org"));
	assert!(state.is_admin("ops@example.org"));
	assert!(!state.is_admin("alice"));
}

/// A SCIM PATCH body with the given operations.
fn patch_of(operations: serde_json::Value) -> serde_json::Value {
	json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations})
}

/// A confined key's PATCH that deactivates `k`, the administrator, is refused and
/// `k` stays enabled.
#[tokio::test]
async fn a_confined_patch_does_not_deactivate_an_administrator() {
	let (world, app) = admin_k_world();
	let body = patch_of(json!([{"op": "replace", "path": "active", "value": false}]));
	let (status, answer) = request_with_body(
		&app,
		"PATCH",
		"/scim/v2/Users/k",
		Some(scim_key()),
		Some(body),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert!(answer.to_string().contains(REFUSED), "{answer}");
	assert!(
		!world.store.dynamic("k").expect("k").disabled,
		"k was suspended"
	);
}

/// A confined key's PATCH that renames `k`, the administrator, is refused and the
/// name stays.
#[tokio::test]
async fn a_confined_patch_does_not_rename_an_administrator() {
	let (world, app) = admin_k_world();
	let before = world.store.dynamic("k").expect("k").display_name;
	let body = patch_of(json!([{"op": "replace", "path": "displayName", "value": "Bob"}]));
	let (status, answer) = request_with_body(
		&app,
		"PATCH",
		"/scim/v2/Users/k",
		Some(scim_key()),
		Some(body),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert!(answer.to_string().contains(REFUSED), "{answer}");
	assert_eq!(world.store.dynamic("k").expect("k").display_name, before);
}

/// A PATCH whose first operation is harmless and whose second deactivates `k` is
/// refused as a whole: the first operation is not applied either.
#[tokio::test]
async fn a_patch_with_a_refused_later_operation_applies_nothing() {
	let (world, app) = admin_k_world();
	let before = world.store.dynamic("k").expect("k");
	let body = patch_of(json!([
		{"op": "replace", "path": "displayName", "value": "Bob"},
		{"op": "replace", "path": "active", "value": false},
	]));
	let (status, answer) = request_with_body(
		&app,
		"PATCH",
		"/scim/v2/Users/k",
		Some(scim_key()),
		Some(body),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert!(answer.to_string().contains(REFUSED), "{answer}");
	let now = world.store.dynamic("k").expect("k stays");
	assert_eq!(now.display_name, before.display_name);
	assert!(!now.disabled, "k was suspended");
}

/// The other spellings of `k` (upper case, outer spaces) name no account, so the
/// PATCH is refused and nothing of `k` changes.
#[tokio::test]
async fn other_spellings_of_an_administrator_are_refused_and_nothing_changes() {
	let (world, app) = admin_k_world();
	let before = world.store.dynamic("k").expect("k");
	for (spelling, encoded) in [("upper case", "K"), ("outer spaces", "%20k%20")] {
		let path = format!("/scim/v2/Users/{encoded}");
		for body in [
			patch_of(json!([{"op": "replace", "path": "active", "value": false}])),
			patch_of(json!([{"op": "replace", "path": "displayName", "value": "Bob"}])),
		] {
			let (status, answer) =
				request_with_body(&app, "PATCH", &path, Some(scim_key()), Some(body)).await;
			assert!(!status.is_success(), "{spelling}: {status} {answer}");
			let now = world.store.dynamic("k").expect("k stays");
			assert_eq!(now.display_name, before.display_name, "{spelling}");
			assert!(!now.disabled, "{spelling}: k was suspended");
		}
	}
}

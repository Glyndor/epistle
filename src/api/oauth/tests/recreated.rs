//! A token, an access token or a refresh token, belongs to the account that
//! held its identifier: removing the account and creating another with the
//! same name does not hand the first one's tokens to the second.

use axum::http::StatusCode;

use super::refresh::{CHALLENGE, VERIFIER, now, post, refresh, refreshing_app, sign_in};
use crate::api::ApiState;
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::directory_store::{AccountId, DynamicAccount};
use crate::test_support::fixtures;

fn add_bob(state: &ApiState) {
	state
		.store()
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: crate::smtp::auth::hash_password(fixtures::password()).expect("hash"),
			..DynamicAccount::default()
		})
		.expect("add bob");
}

fn token_for(state: &ApiState, account: &str, id: Option<AccountId>) -> String {
	let scopes = super::super::scopes::Scopes::parse("read").expect("scopes");
	let authz = state.authz().expect("authz");
	authz
		.issue_token(
			account,
			id,
			&scopes,
			&authz.random_code().expect("jti"),
			now(),
			None,
		)
		.expect("token")
}

fn admits(state: &ApiState, token: &str) -> bool {
	state.oauth_principal(token, None).is_some()
}

#[tokio::test]
async fn an_access_token_is_the_token_of_the_account_that_held_its_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, state) = refreshing_app(dir.path());
	let held = state
		.store()
		.account_id("bob")
		.expect("bob has an identifier");

	assert!(admits(&state, &token_for(&state, "bob", Some(held))));
	assert!(
		!admits(&state, &token_for(&state, "bob", None)),
		"a token that names no identifier is not the token of an account that holds one"
	);
	assert!(
		!admits(&state, &token_for(&state, "bob", Some(AccountId::new()))),
		"another identifier"
	);
	assert!(
		!admits(&state, &token_for(&state, "alice", Some(AccountId::new()))),
		"an account that holds no identifier is not the one the token was issued to"
	);
	assert!(
		admits(&state, &token_for(&state, "alice", None)),
		"an account that holds none is judged by its name"
	);
}

#[tokio::test]
async fn tokens_of_a_removed_account_do_not_authenticate_the_one_that_takes_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let access = body["access_token"].as_str().expect("access").to_string();
	let refresh_token = body["refresh_token"].as_str().expect("refresh").to_string();
	assert!(admits(&state, &access));
	assert_eq!(super::super::refresh::live_records(dir.path()), 1);

	remove_account(
		state.store(),
		state.spool(),
		state.data_dir(),
		"bob",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(
		super::super::refresh::live_records(dir.path()),
		0,
		"the removal deletes the family"
	);
	add_bob(&state);

	assert!(
		!admits(&state, &access),
		"the old access token names the new account and is refused"
	);
	let (status, answer) = refresh(&app, &refresh_token).await;
	assert_eq!(
		(status, answer["error"].as_str()),
		(StatusCode::BAD_REQUEST, Some("invalid_grant"))
	);

	let fresh = sign_in(&app, "bob@example.org", "read").await;
	assert!(admits(
		&state,
		fresh["access_token"].as_str().expect("access")
	));
}

#[tokio::test]
async fn a_token_issued_before_the_identifiers_does_not_come_back_with_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, state) = refreshing_app(dir.path());
	let legacy = token_for(&state, "bob", None);
	assert!(
		!admits(&state, &legacy),
		"refused as soon as the account has one"
	);

	remove_account(
		state.store(),
		state.spool(),
		state.data_dir(),
		"bob",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	add_bob(&state);
	assert!(
		!admits(&state, &legacy),
		"nor does it open the account that took the name"
	);
}

#[tokio::test]
async fn a_family_begun_with_another_identifier_is_refused_and_ended() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let token = body["refresh_token"].as_str().expect("refresh").to_string();

	// The sibling file names the account that held another identifier, as a
	// family that outlived its account would.
	let path = dir.path().join("oauth_refresh_ids.json");
	let mut ids: serde_json::Value =
		serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
	let held = state.store().account_id("bob").map(|id| id.to_string());
	for id in ids["families"]
		.as_object_mut()
		.expect("families")
		.values_mut()
	{
		assert_eq!(
			id.as_str(),
			held.as_deref(),
			"the family keeps the identifier of the account it was granted to"
		);
		*id = serde_json::Value::String(AccountId::new().to_string());
	}
	std::fs::write(&path, serde_json::to_vec(&ids).expect("json")).expect("write");

	let (status, answer) = refresh(&app, &token).await;
	assert_eq!(
		(status, answer["error"].as_str()),
		(StatusCode::BAD_REQUEST, Some("invalid_grant"))
	);
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_family_without_an_entry_is_judged_by_the_name_and_bound_to_the_account_that_holds_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let token = body["refresh_token"].as_str().expect("refresh").to_string();
	std::fs::remove_file(dir.path().join("oauth_refresh_ids.json")).expect("remove");

	let (status, answer) = refresh(&app, &token).await;
	assert_eq!(status, StatusCode::OK, "{answer}");
	assert!(answer["refresh_token"].is_string());
	assert!(
		admits(&state, answer["access_token"].as_str().expect("access")),
		"the new access token names the identifier the account holds"
	);
	let ids = std::fs::read_to_string(dir.path().join("oauth_refresh_ids.json")).expect("ids");
	assert!(
		ids.contains(&state.store().account_id("bob").expect("id").to_string()),
		"the family is bound from then on"
	);
}

#[tokio::test]
async fn the_store_keeps_the_shape_a_release_that_refuses_unknown_fields_reads() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = refreshing_app(dir.path());
	sign_in(&app, "bob@example.org", "read").await;

	let store: serde_json::Value = serde_json::from_slice(
		&std::fs::read(dir.path().join("oauth_refresh.json")).expect("read"),
	)
	.expect("json");
	let known = [
		"family",
		"account",
		"scope",
		"credential",
		"expires_at",
		"rotated",
	];
	assert_eq!(store.as_object().expect("store").len(), 1);
	for record in store["tokens"].as_object().expect("tokens").values() {
		for field in record.as_object().expect("record").keys() {
			assert!(
				known.contains(&field.as_str()),
				"{field} would make the store unreadable to the release before"
			);
		}
	}
	assert!(dir.path().join("oauth_refresh_ids.json").is_file());
}

#[tokio::test]
async fn the_identifiers_of_ended_families_do_not_pile_up() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = refreshing_app(dir.path());
	for _ in 0..3 {
		let body = sign_in(&app, "bob@example.org", "read").await;
		let token = body["refresh_token"].as_str().expect("refresh");
		let (status, _) = post(&app, "/oauth/revoke", &format!("token={token}")).await;
		assert_eq!(status, StatusCode::OK);
	}
	// Each step on the store drops the entries of the families that had ended
	// before it began, so only the last family's entry is left.
	let body = sign_in(&app, "bob@example.org", "read").await;
	assert!(body["refresh_token"].is_string());
	let ids: serde_json::Value = serde_json::from_slice(
		&std::fs::read(dir.path().join("oauth_refresh_ids.json")).expect("read"),
	)
	.expect("json");
	assert_eq!(ids["families"].as_object().expect("families").len(), 1);
}

#[tokio::test]
async fn a_code_of_a_removed_account_is_not_redeemed_by_the_one_that_took_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let password = fixtures::password().replace(' ', "%20");

	// An authorization code, and a device grant approved, for the first bob.
	let (status, code) = post(
		&app,
		"/oauth/authorize",
		&format!(
			"client_id=cli&code_challenge={CHALLENGE}&code_challenge_method=S256\
			 &login=bob@example.org&password={password}&scope=read"
		),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{code}");
	let (status, device) = post(
		&app,
		"/oauth/device_authorization",
		"client_id=cli&scope=read",
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{device}");
	let (status, approved) = post(
		&app,
		"/oauth/device/approve",
		&format!(
			"user_code={}&login=bob@example.org&password={password}",
			device["user_code"].as_str().expect("user code")
		),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{approved}");

	remove_account(
		state.store(),
		state.spool(),
		state.data_dir(),
		"bob",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	add_bob(&state);

	let redeem_code = format!(
		"client_id=cli&grant_type=authorization_code&code={}&code_verifier={VERIFIER}",
		code["code"].as_str().expect("code")
	);
	let redeem_device = format!(
		"client_id=cli&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}",
		device["device_code"].as_str().expect("device code")
	);
	for form in [redeem_code, redeem_device] {
		let (status, answer) = post(&app, "/oauth/token", &form).await;
		assert_eq!(
			(status, answer["error"].as_str()),
			(StatusCode::BAD_REQUEST, Some("invalid_grant")),
			"{form}"
		);
	}
	assert_eq!(
		super::super::refresh::live_records(dir.path()),
		0,
		"no family was begun for the new account"
	);
	let fresh = sign_in(&app, "bob@example.org", "read").await;
	assert!(admits(
		&state,
		fresh["access_token"].as_str().expect("access")
	));
}

/// The `aid` claim of a JWT, read without verifying it.
fn aid_of(jwt: &str) -> String {
	use base64::Engine;
	let payload = jwt.split('.').nth(1).expect("payload");
	let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
		.decode(payload)
		.expect("base64");
	let claims: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
	claims["aid"].as_str().expect("aid").to_string()
}

#[tokio::test]
async fn a_refresh_signs_with_the_identifier_it_checked_when_the_account_is_replaced_during_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let token = body["refresh_token"].as_str().expect("refresh").to_string();
	let old = state.store().account_id("bob").expect("identifier");

	// While the refresh holds the account, between the check of the family
	// and the write of its store, another thread removes the account and
	// creates it again. It has to wait for the refresh to end.
	let replacer = std::sync::Arc::new(std::sync::Mutex::new(None));
	let slot = std::sync::Arc::clone(&replacer);
	let other = state.clone();
	crate::storage::locked::before_write::run_once(
		&dir.path().join("oauth_refresh.json"),
		move || {
			let handle = std::thread::spawn(move || {
				other.store().remove("bob").expect("remove");
				add_bob(&other);
			});
			*slot.lock().expect("slot") = Some(handle);
		},
	);
	let (status, answer) = refresh(&app, &token).await;
	assert_eq!(status, StatusCode::OK, "{answer}");
	let access = answer["access_token"].as_str().expect("access").to_string();
	replacer
		.lock()
		.expect("slot")
		.take()
		.expect("the step ran")
		.join()
		.expect("replacer");

	assert_eq!(
		aid_of(&access),
		old.to_string(),
		"the identifier it checked"
	);
	assert_ne!(
		state.store().account_id("bob"),
		Some(old),
		"the name was taken again"
	);
	assert!(
		!admits(&state, &access),
		"the token does not open the account that took the name"
	);
}

#[tokio::test]
async fn a_write_that_fails_between_the_two_files_leaves_every_family_its_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	sign_in(&app, "bob@example.org", "read").await;
	let id = state.store().account_id("bob");
	let store_path = dir.path().join("oauth_refresh.json");
	let ids_path = dir.path().join("oauth_refresh_ids.json");
	let store_before = std::fs::read(&store_path).expect("store");
	let ids_before = std::fs::read(&ids_path).expect("ids");

	// The store cannot be written: a folder where the file is.
	let blocked = store_path.clone();
	crate::storage::locked::before_write::run_once(&store_path, move || {
		std::fs::remove_file(&blocked).expect("remove");
		std::fs::create_dir(&blocked).expect("block");
	});
	let failed = crate::api::oauth::forget_account(dir.path(), "bob", id);
	assert!(failed.is_err(), "{failed:?}");
	std::fs::remove_dir(&store_path).expect("unblock");
	std::fs::write(&store_path, &store_before).expect("restore");
	assert_eq!(
		std::fs::read(&ids_path).expect("ids"),
		ids_before,
		"the family that is still stored keeps its identifier"
	);

	// Run again, the removal finishes, and the identifier goes with the family.
	assert_eq!(
		crate::api::oauth::forget_account(dir.path(), "bob", id).expect("forget"),
		1
	);
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
	let ids: serde_json::Value =
		serde_json::from_slice(&std::fs::read(&ids_path).expect("ids")).expect("json");
	assert!(ids["families"].as_object().expect("families").is_empty());
}

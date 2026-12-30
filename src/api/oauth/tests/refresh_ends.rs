//! A family that ends takes its access tokens with it: reuse, an account that
//! changes, the cap on live access tokens, the list that keeps them, and a
//! revocation whose write fails and is retried.

use axum::http::StatusCode;

use super::super::refresh::{
	FirstToken, Issued, Next, Outcome, SessionCap, revoke, rotate, start_family,
};
use super::refresh::{MONTH, now, refresh, refreshing_app, sign_in};
use super::revoke::revocation_family::session_status;
use crate::test_support::fixtures;

#[tokio::test]
async fn reuse_ends_the_access_tokens_of_the_family_at_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = refreshing_app(dir.path());
	let first = sign_in(&app, "alice@example.org", "read").await;
	let old = first["refresh_token"]
		.as_str()
		.expect("refresh")
		.to_string();
	let first_access = first["access_token"].as_str().expect("access").to_string();
	let (status, second) = refresh(&app, &old).await;
	assert_eq!(status, StatusCode::OK, "{second}");
	let second_access = second["access_token"].as_str().expect("access").to_string();
	assert_eq!(session_status(&app, &first_access).await, StatusCode::OK);
	assert_eq!(session_status(&app, &second_access).await, StatusCode::OK);

	// The retired token comes back: both access tokens of the family end.
	let (status, body) = refresh(&app, &old).await;
	assert_eq!(
		(status, body["error"].as_str()),
		(StatusCode::BAD_REQUEST, Some("invalid_grant"))
	);
	assert_eq!(
		session_status(&app, &first_access).await,
		StatusCode::UNAUTHORIZED
	);
	assert_eq!(
		session_status(&app, &second_access).await,
		StatusCode::UNAUTHORIZED
	);
}

#[tokio::test]
async fn a_family_ended_by_an_account_change_takes_its_access_tokens_with_it() {
	enum Change {
		Disabled,
		PasswordChanged,
	}
	for change in [Change::Disabled, Change::PasswordChanged] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (app, state) = refreshing_app(dir.path());
		let granted = sign_in(&app, "bob@example.org", "read").await;
		let (status, rotated) =
			refresh(&app, granted["refresh_token"].as_str().expect("refresh")).await;
		assert_eq!(status, StatusCode::OK, "{rotated}");
		let current = rotated["refresh_token"].as_str().expect("refresh");
		let accesses = [
			granted["access_token"].as_str().expect("access"),
			rotated["access_token"].as_str().expect("access"),
		];
		match change {
			Change::Disabled => {
				state.store().set_disabled("bob", true).expect("disable");
			}
			Change::PasswordChanged => {
				let new_hash =
					crate::smtp::auth::hash_password(&fixtures::fresh_secret()).expect("hash");
				state
					.store()
					.set_password_hash("bob", new_hash, None)
					.expect("change");
			}
		}
		let (status, body) = refresh(&app, current).await;
		assert_eq!(
			(status, body["error"].as_str()),
			(StatusCode::BAD_REQUEST, Some("invalid_grant"))
		);
		for token in accesses {
			assert_eq!(session_status(&app, token).await, StatusCode::UNAUTHORIZED);
		}
	}
}

#[test]
fn a_family_at_the_cap_refuses_a_refresh_and_its_revocation_covers_every_access_token() {
	let dir = tempfile::tempdir().expect("tempdir");
	let at = now();
	let ttl = MONTH;
	let first = Issued::new("jti-0", at + 900);
	let token = |i: u64| format!("refresh-{i}");
	start_family(
		dir.path(),
		&FirstToken {
			token: &token(0),
			family: "family",
			account: "bob",
			account_id: None,
			scope: "read",
			credential: "credential",
			access: &first,
		},
		at + ttl,
		at,
		&SessionCap::legacy(),
	)
	.expect("start");
	// Each exchange adds a live access token: 64 in all, then the 65th is refused.
	for i in 1..super::super::refresh::MAX_ACCESS_TOKENS as u64 {
		let access = Issued::new(&format!("jti-{i}"), at + 900);
		let outcome = rotate(
			dir.path(),
			&token(i - 1),
			Next {
				token: &token(i),
				access: &access,
			},
			ttl,
			at,
			|_, kept, _| Some(kept),
			|_| true,
		)
		.expect("rotate");
		assert!(matches!(outcome, Outcome::Rotated { .. }), "exchange {i}");
	}
	let access = Issued::new("jti-64", at + 900);
	let outcome = rotate(
		dir.path(),
		&token(63),
		Next {
			token: &token(64),
			access: &access,
		},
		ttl,
		at,
		|_, kept, _| Some(kept),
		|_| true,
	)
	.expect("rotate");
	assert!(matches!(outcome, Outcome::Refused), "65th refused");

	// Revoking the family, with the token it still holds, ends all 64.
	super::super::refresh::revoke(dir.path(), &token(63), at).expect("revoke");
	for i in 0..64 {
		assert!(
			!super::super::revocation::is_live(dir.path(), &format!("jti-{i}"), at),
			"jti-{i} is still live"
		);
	}
}

#[test]
fn an_access_token_past_its_expiry_leaves_the_family_list() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ttl = MONTH;
	let first = Issued::new("jti-100", 100);
	start_family(
		dir.path(),
		&FirstToken {
			token: "refresh-0",
			family: "family",
			account: "bob",
			account_id: None,
			scope: "read",
			credential: "credential",
			access: &first,
		},
		50 + ttl,
		50,
		&SessionCap::legacy(),
	)
	.expect("start");
	let second = Issued::new("jti-200", 200);
	rotate(
		dir.path(),
		"refresh-0",
		Next {
			token: "refresh-1",
			access: &second,
		},
		ttl,
		60,
		|_, kept, _| Some(kept),
		|_| true,
	)
	.expect("rotate");
	let third = Issued::new("jti-400", 400);
	rotate(
		dir.path(),
		"refresh-1",
		Next {
			token: "refresh-2",
			access: &third,
		},
		ttl,
		150,
		|_, kept, _| Some(kept),
		|_| true,
	)
	.expect("rotate");
	let ids: serde_json::Value = serde_json::from_slice(
		&std::fs::read(dir.path().join("oauth_refresh_ids.json")).expect("ids"),
	)
	.expect("json");
	let expiries: Vec<u64> = ids["access"]["family"]
		.as_array()
		.expect("family")
		.iter()
		.map(|entry| entry["expires_at"].as_u64().expect("expiry"))
		.collect();
	assert_eq!(expiries, vec![200, 400]);
}

#[test]
fn a_failed_revocation_write_keeps_the_family_and_a_retry_ends_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let at = now();
	let access = Issued::new("jti-live", at + 900);
	start_family(
		dir.path(),
		&FirstToken {
			token: "refresh-0",
			family: "family",
			account: "bob",
			account_id: None,
			scope: "read",
			credential: "credential",
			access: &access,
		},
		at + MONTH,
		at,
		&SessionCap::legacy(),
	)
	.expect("start");

	// The revocations file cannot be written: a folder where the file is.
	let revocations = dir.path().join("oauth_revocations.json");
	let blocked = revocations.clone();
	crate::storage::locked::before_write::run_once(&revocations, move || {
		std::fs::create_dir(&blocked).expect("block");
	});
	assert!(super::super::refresh::revoke(dir.path(), "refresh-0", at).is_err());
	assert_eq!(super::super::refresh::live_records(dir.path()), 1);

	// Unblocked, the retry revokes the access token and ends the family.
	std::fs::remove_dir(&revocations).expect("unblock");
	super::super::refresh::revoke(dir.path(), "refresh-0", at).expect("revoke");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
	assert!(!super::super::revocation::is_live(
		dir.path(),
		"jti-live",
		at
	));
}

#[test]
fn a_damaged_refresh_store_is_named_without_its_text() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(
		dir.path().join("oauth_refresh.json"),
		r#"{"tokens": "marker-never-quoted"}"#,
	)
	.expect("write");
	let error = revoke(dir.path(), "any-token", now()).expect_err("the store does not parse");
	let message = error.to_string();
	assert!(message.contains("oauth_refresh.json cannot be parsed at line 1, column "));
	assert!(!message.contains("marker-never-quoted"));
}

//! Revoking a refresh token ends the access tokens its grant gave, and leaves
//! the access tokens of another grant working. The revocation file keeps each
//! access token under the digest of its identifier, never the identifier.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use tower::ServiceExt;

use super::super::refresh::{post, refresh, refreshing_app, sign_in};

/// The status of a JMAP session request that carries `token`.
pub(in super::super) async fn session_status(app: &axum::Router, token: &str) -> StatusCode {
	let mut request = Request::builder()
		.method("GET")
		.uri("/jmap/session")
		.header(header::AUTHORIZATION, format!("Bearer {token}"))
		.body(Body::empty())
		.expect("request");
	request
		.extensions_mut()
		.insert(ConnectInfo(std::net::SocketAddr::from((
			[203, 0, 113, 1],
			12345,
		))));
	app.clone()
		.oneshot(request)
		.await
		.expect("response")
		.status()
}

/// The `jti` of a JWT, read without verifying it.
fn jti_of(jwt: &str) -> String {
	let payload = jwt.split('.').nth(1).expect("payload");
	let claims: serde_json::Value =
		serde_json::from_slice(&B64URL.decode(payload).expect("base64")).expect("json");
	claims["jti"].as_str().expect("jti").to_string()
}

#[tokio::test]
async fn revoking_a_refresh_token_ends_the_access_tokens_of_its_grant_only() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = refreshing_app(dir.path());
	let granted = sign_in(&app, "alice@example.org", "read").await;
	let other = sign_in(&app, "alice@example.org", "read").await;
	let (status, rotated) = refresh(
		&app,
		granted["refresh_token"].as_str().expect("refresh token"),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{rotated}");
	let current = rotated["refresh_token"].as_str().expect("refresh token");
	let first_access = granted["access_token"].as_str().expect("access token");
	let second_access = rotated["access_token"].as_str().expect("access token");
	let other_access = other["access_token"].as_str().expect("access token");
	for token in [first_access, second_access, other_access] {
		assert_eq!(session_status(&app, token).await, StatusCode::OK);
	}

	let (status, _) = post(&app, "/oauth/revoke", &format!("token={current}")).await;
	assert_eq!(status, StatusCode::OK);
	for token in [first_access, second_access] {
		assert_eq!(session_status(&app, token).await, StatusCode::UNAUTHORIZED);
	}
	assert_eq!(session_status(&app, other_access).await, StatusCode::OK);
	let (status, body) = refresh(&app, current).await;
	assert_eq!(
		(status, body["error"].as_str()),
		(StatusCode::BAD_REQUEST, Some("invalid_grant"))
	);

	let persisted =
		std::fs::read_to_string(dir.path().join("oauth_revocations.json")).expect("revocations");
	assert!(persisted.contains("sha256:"));
	for token in [first_access, second_access] {
		assert!(!persisted.contains(&jti_of(token)));
	}
}

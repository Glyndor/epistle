use super::base::{keys, state_with_authz, state_with_bans};
use super::*;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use tower::ServiceExt;

async fn post(app: &axum::Router, path: &str, peer: &str, forwarded: &str, form: &str) -> Response {
	let mut request = Request::builder()
		.method("POST")
		.uri(path)
		.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
		.header("x-forwarded-for", forwarded)
		.body(Body::from(form.to_owned()))
		.unwrap();
	request
		.extensions_mut()
		.insert(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
	app.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn forwarded_oauth_grants_are_counted_per_client_with_retry_after() {
	let dir = tempfile::tempdir().unwrap();
	let state = state_with_authz(dir.path(), &keys())
		.with_trusted_proxies(vec![crate::cidr::Cidr::parse("10.0.0.0/8").unwrap()]);
	let app = crate::api::router(state.clone());
	for _ in 0..10 {
		assert_eq!(
			post(
				&app,
				"/oauth/device_authorization",
				"10.0.0.1:80",
				"192.0.2.99, 198.51.100.1, 10.0.0.2",
				"client_id=cli"
			)
			.await
			.status(),
			StatusCode::OK
		);
	}
	let response = post(
		&app,
		"/oauth/device_authorization",
		"10.0.0.1:80",
		"198.51.100.1",
		"client_id=cli",
	)
	.await;
	assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
	let retry: u64 = response.headers()[header::RETRY_AFTER]
		.to_str()
		.unwrap()
		.parse()
		.unwrap();
	assert!((590..=600).contains(&retry));
	assert_eq!(
		post(
			&app,
			"/oauth/device_authorization",
			"10.0.0.1:80",
			"198.51.100.2",
			"client_id=cli"
		)
		.await
		.status(),
		StatusCode::OK
	);
	let devices = state.authz().unwrap().devices.lock().unwrap();
	assert_eq!(
		devices
			.values()
			.filter(|g| g.client
				== Some((
					false,
					u64::from(u32::from(std::net::Ipv4Addr::new(198, 51, 100, 1)))
				)))
			.count(),
		10
	);
}

#[tokio::test]
async fn oauth_grants_ignore_untrusted_forwarding_and_group_forwarded_ipv6() {
	for (peer, prefix, extra_peer, extra_prefix) in [
		("192.0.2.1:80", "198.51.100.", "192.0.2.2:80", "203.0.113."),
		(
			"10.0.0.1:80",
			"2001:db8:1:2::",
			"10.0.0.1:80",
			"2001:db8:1:3::",
		),
	] {
		let dir = tempfile::tempdir().unwrap();
		let state = state_with_authz(dir.path(), &keys())
			.with_trusted_proxies(vec![crate::cidr::Cidr::parse("10.0.0.0/8").unwrap()]);
		let app = crate::api::router(state.clone());
		for host in 1..=10 {
			assert_eq!(
				post(
					&app,
					"/oauth/device_authorization",
					peer,
					&format!("{prefix}{host}"),
					"client_id=cli"
				)
				.await
				.status(),
				StatusCode::OK
			);
		}
		assert_eq!(
			post(
				&app,
				"/oauth/device_authorization",
				peer,
				&format!("{prefix}99"),
				"client_id=cli"
			)
			.await
			.status(),
			StatusCode::TOO_MANY_REQUESTS
		);
		// A different /64 (or, for the untrusted IPv4 case, a different peer)
		// must still have its own budget. Without this, attributing the grants
		// to the proxy's IP would let the proxy share one bucket and the test
		// would still pass on the first eleven requests.
		assert_eq!(
			post(
				&app,
				"/oauth/device_authorization",
				extra_peer,
				&format!("{extra_prefix}1"),
				"client_id=cli"
			)
			.await
			.status(),
			StatusCode::OK
		);
		// For the IPv6 case, the stored client bucket of the first ten grants
		// must be the forwarded address, not the peer, otherwise IPv6 clients
		// would share the proxy's per-client cap and the per-/48 cap would be
		// bypassed.
		if let Ok(first_ip) = format!("{prefix}1").parse::<std::net::IpAddr>()
			&& first_ip.is_ipv6()
		{
			let devices = state.authz().unwrap().devices.lock().unwrap();
			let expected = device::client_bucket(first_ip);
			let stored_with_bucket = devices
				.values()
				.filter(|g| g.client == Some(expected))
				.count();
			assert!(
				stored_with_bucket >= 10,
				"expected at least 10 grants stored with the forwarded bucket, got {stored_with_bucket}"
			);
		}
	}
}

#[tokio::test]
async fn oauth_retry_after_matches_poll_deadline_and_grant_expiry() {
	let dir = tempfile::tempdir().unwrap();
	let state = state_with_authz(dir.path(), &keys());
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs();
	let authz = state.authz().unwrap();
	{
		let mut devices = authz.devices.lock().unwrap();
		for n in 0..10 {
			devices.insert(
				format!("grant-{n}"),
				DeviceGrant {
					scopes: crate::api::oauth::scopes::Scopes::requested(None).unwrap(),
					user_code: format!("USER-{n}"),
					approved_account: None,
					approved_id: None,
					credential_mark: None,
					expires_at: now + 47 + n,
					next_poll_at: now + 47,
					client: Some(device::client_bucket("192.0.2.1".parse().unwrap())),
					client_id: String::new(),
				},
			);
		}
	}
	let app = crate::api::router(state.clone());
	let response = post(
		&app,
		"/oauth/device_authorization",
		"192.0.2.1:80",
		"",
		"client_id=cli",
	)
	.await;
	assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
	let seconds: u64 = response.headers()[header::RETRY_AFTER]
		.to_str()
		.unwrap()
		.parse()
		.unwrap();
	assert!((45..=47).contains(&seconds));
	let response = post(
		&app,
		"/oauth/token",
		"192.0.2.1:80",
		"",
		"grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=grant-0",
	)
	.await;
	assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
	assert_eq!(response.headers()[header::RETRY_AFTER], "5");
}

#[tokio::test(flavor = "multi_thread")]
async fn oauth_password_checks_use_the_forwarded_client_address() {
	let dir = tempfile::tempdir().unwrap();
	let bans = crate::antispam::bans::tests::base::FakeBanStore::new(
		crate::antispam::bans::BanPolicy::default(),
	);
	// The forwarded address of an untrusted hop's claim and the untrusted
	// peer itself are banned: only the real client behind the proxy passes.
	for banned in ["203.0.113.1", "192.0.2.1"] {
		bans.arm_ban(
			&crate::antispam::bans::subject_ip(banned.parse().unwrap()),
			crate::antispam::bans::BanInfo {
				until_secs: u64::MAX,
				reason: "test".into(),
			},
		);
	}
	let state = state_with_bans(dir.path(), &keys(), std::sync::Arc::new(bans))
		.with_trusted_proxies(vec![crate::cidr::Cidr::parse("10.0.0.0/8").unwrap()]);
	let secret = crate::test_support::fixtures::password();
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs();
	state.authz().unwrap().devices.lock().unwrap().insert(
		"approval-grant".into(),
		DeviceGrant {
			scopes: crate::api::oauth::scopes::Scopes::requested(None).unwrap(),
			user_code: "USER-CODE".into(),
			approved_account: None,
			approved_id: None,
			credential_mark: None,
			expires_at: now + 600,
			next_poll_at: 0,
			client: None,
			client_id: String::new(),
		},
	);
	let app = crate::api::router(state);
	for (path, fields) in [
		(
			"/oauth/authorize",
			"client_id=cli&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		),
		("/oauth/device/approve", "user_code=USER-CODE"),
	] {
		let form = format!("login=alice@example.org&password={secret}&{fields}");
		assert_eq!(
			post(&app, path, "10.0.0.1:80", "203.0.113.1", &form)
				.await
				.status(),
			StatusCode::BAD_REQUEST
		);
		assert_eq!(
			post(&app, path, "192.0.2.1:80", "198.51.100.1", &form)
				.await
				.status(),
			StatusCode::BAD_REQUEST
		);
		assert_eq!(
			post(&app, path, "10.0.0.1:80", "198.51.100.1, 10.0.0.2", &form)
				.await
				.status(),
			StatusCode::OK
		);
	}
}

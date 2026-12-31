//! Who may read the DNS routes and what each key sees.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::StatusCode;

use super::fixture::*;

const ROUTES: [&str; 2] = ["/api/v1/dns/records", "/api/v1/dns/verify"];

#[tokio::test]
async fn a_request_without_a_credential_is_refused() {
	let world = world();
	for route in ROUTES {
		let (status, _, _) = get_with_headers(&world.state, route, None).await;
		assert_eq!(status, StatusCode::UNAUTHORIZED, "{route}");
		let (status, _, _) = get_with_headers(&world.state, route, Some("not-a-key")).await;
		assert_eq!(status, StatusCode::UNAUTHORIZED, "{route}");
	}
}

/// A key that is valid but holds neither `read` is turned away: the routes
/// are reads, so `write` and `send` do not open them.
#[tokio::test]
async fn a_key_without_the_read_scope_is_refused() {
	let dns = Arc::new(Recording::default());
	let world = world_with("", dns.clone());
	for route in ROUTES {
		for secret in [WRITER, SENDER] {
			let (status, body) = get(&world, route, secret).await;
			assert_eq!(status, StatusCode::FORBIDDEN, "{route}: {body}");
		}
	}
	assert!(dns.names().is_empty(), "nothing was looked up for them");
}

/// A key bound to one account has no business with the domains' DNS.
#[tokio::test]
async fn an_account_bound_key_is_refused() {
	let world = world();
	for route in ROUTES {
		let (status, body) = get(&world, route, BOUND).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{route}: {body}");
	}
}

#[tokio::test]
async fn the_unconfined_key_lists_every_domain_and_the_mail_host() {
	let world = world();
	let (status, body) = get(&world, "/api/v1/dns/records", READER).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let names: Vec<&str> = body["records"]
		.as_array()
		.expect("records")
		.iter()
		.map(|row| row["name"].as_str().expect("name"))
		.collect();
	for domain in ["a.example", "b.example", "c.example"] {
		assert!(
			names.contains(&format!("_dmarc.{domain}").as_str()),
			"{domain}"
		);
	}
	let host = body["records"]
		.as_array()
		.unwrap()
		.iter()
		.find(|row| row["name"] == HOST && row["type"] == "A")
		.expect("the address of the mail host");
	assert_eq!(host["value"], "192.0.2.10");
}

#[tokio::test]
async fn a_confined_key_lists_its_domains_and_not_the_mail_host() {
	let world = world();
	let (status, body) = get(&world, "/api/v1/dns/records", CONFINED).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let rows = body["records"].as_array().expect("records");
	assert!(!rows.is_empty());
	for row in rows {
		let name = row["name"].as_str().expect("name");
		assert!(
			name.ends_with("a.example"),
			"{name} is not under the key's domain"
		);
		assert!(
			row["type"] != "A" && row["type"] != "AAAA" && row["type"] != "TLSA",
			"{row}: a record of the mail host reached a confined key"
		);
		assert!(!row.to_string().contains("192.0.2.10"), "{row}");
	}
	assert!(!body.to_string().contains("b.example"));
	assert!(!body.to_string().contains("c.example"));
}

#[tokio::test]
async fn a_domain_of_another_tenant_answers_as_one_that_is_not_hosted() {
	let world = world();
	for route in ROUTES {
		let foreign = get(&world, &format!("{route}?domain=b.example"), CONFINED).await;
		let absent = get(&world, &format!("{route}?domain=nope.example"), CONFINED).await;
		assert_eq!(foreign.0, StatusCode::NOT_FOUND, "{route}: {}", foreign.1);
		assert_eq!(foreign, absent, "{route}: the status tells them apart");
		let unconfined = get(&world, &format!("{route}?domain=nope.example"), READER).await;
		assert_eq!(unconfined, absent, "{route}");
	}
}

#[tokio::test]
async fn naming_a_domain_gives_its_records_without_the_mail_host() {
	let world = world();
	let (status, body) = get(&world, "/api/v1/dns/records?domain=B.Example", token()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let rows = body["records"].as_array().expect("records");
	assert!(
		rows.iter()
			.all(|row| row["name"].to_string().contains("b.example")),
		"{body}"
	);
	assert!(rows.iter().all(|row| row["type"] != "A"), "{body}");
	let (status, _) = get(&world, "/api/v1/dns/records?domain=A.EXAMPLE", CONFINED).await;
	assert_eq!(status, StatusCode::OK, "its own domain in any case");
}

/// A key confined to a domain the server does not host reaches nothing, and
/// nothing is read or looked up on its behalf.
#[tokio::test]
async fn a_key_confined_elsewhere_gets_an_empty_answer() {
	let dns = Arc::new(Recording::default());
	let world = world_with("", dns.clone());
	let (status, body) = get(&world, "/api/v1/dns/records", ELSEWHERE).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["records"], serde_json::json!([]));
	let (status, body) = get(&world, "/api/v1/dns/verify", ELSEWHERE).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		body,
		serde_json::json!({"ok": true, "result": "ok", "groups": []})
	);
	assert!(dns.names().is_empty(), "{:?}", dns.names());
}

/// Naming two domains must not widen what a confined key reaches.
#[tokio::test]
async fn a_repeated_domain_parameter_does_not_reach_the_second_name() {
	let world = world();
	for route in ROUTES {
		let (status, body) = get(
			&world,
			&format!("{route}?domain=a.example&domain=b.example"),
			CONFINED,
		)
		.await;
		assert!(
			!body.to_string().contains("b.example"),
			"{route}: {status} {body}"
		);
	}
}

/// Without the live configuration the routes have nothing to answer from,
/// and say so without guessing.
#[tokio::test]
async fn a_server_without_a_live_configuration_fails_closed() {
	let world = build(&three(), "", Arc::new(Recording::default()), false);
	for route in ROUTES {
		let (status, body) = get(&world, route, token()).await;
		assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{route}: {body}");
	}
}

/// The SPF check of `a.example`, whose record authorises nobody, and the
/// whole answer it came in.
async fn spf_of_a(secret: &str) -> (serde_json::Value, String) {
	let dns = Arc::new(Recording {
		txt: [("a.example".to_string(), vec!["v=spf1 -all".to_string()])].into(),
		..Default::default()
	});
	let world = world_with("", dns);
	let route = "/api/v1/dns/verify?domain=a.example";
	let (status, body) = get(&world, route, secret).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let check = body["groups"][0]["checks"]
		.as_array()
		.expect("checks")
		.iter()
		.find(|check| check["kind"] == "SPF")
		.expect("SPF")
		.clone();
	(check, body.to_string())
}

#[tokio::test]
async fn a_confined_key_is_not_told_the_address_of_the_mail_host() {
	let (check, body) = spf_of_a(CONFINED).await;
	assert_eq!(check["status"], "error", "{check}");
	let detail = check["detail"].as_str().expect("detail");
	assert!(detail.contains("not evaluated for this key"), "{detail}");
	assert!(!body.contains("192.0.2.10"), "{body}");
}

/// Naming a domain leaves the host out of the answer, and a key with no
/// restriction still reads which address the record refuses.
#[tokio::test]
async fn an_unrestricted_key_is_told_which_address_the_record_refuses() {
	let (check, _) = spf_of_a(READER).await;
	let detail = check["detail"].as_str().expect("detail");
	assert!(detail.starts_with("fail for 192.0.2.10"), "{detail}");
}

/// A DKIM key that is a FIFO with no writer, so that computing the records
/// does not end. Dropping it lets the reader go, also when a test fails.
struct StuckKey {
	dir: tempfile::TempDir,
	key: PathBuf,
}

impl StuckKey {
	fn new() -> Self {
		let dir = tempfile::tempdir().expect("tempdir");
		let key = dir.path().join("dkim.pem");
		let path = std::ffi::CString::new(key.as_os_str().as_bytes()).expect("path");
		// SAFETY: `path` is a NUL-terminated string that outlives the call.
		assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
		StuckKey { dir, key }
	}
}

impl Drop for StuckKey {
	fn drop(&mut self) {
		// Later reads find a plain file; the one blocked on the FIFO gets
		// its end of file from a writer that opens and closes.
		let held = self.dir.path().join("held");
		let _ = std::fs::rename(&self.key, &held);
		let _ = std::fs::write(&self.key, "not a key");
		let _ = std::fs::OpenOptions::new()
			.write(true)
			.custom_flags(libc::O_NONBLOCK)
			.open(held);
	}
}

/// The thread that computes the records outlives the deadline, so the place
/// is not free until that thread ends.
#[tokio::test(start_paused = true)]
async fn a_plan_that_does_not_end_keeps_its_place_after_the_deadline() {
	let stuck = StuckKey::new();
	let extra = format!("[dkim]\nselector = 'ed1'\nkey_file = {:?}\n", stuck.key);
	let world = world_with(&extra, Arc::new(Recording::default()));
	let state = world.state.clone();
	let request = tokio::spawn(async move {
		get_with_headers(&state, "/api/v1/dns/verify", Some(token()))
			.await
			.0
	});
	// The paused clock does not move by itself while a blocking thread runs.
	while world.state.dns_places_in_progress() == 0 {
		assert!(!request.is_finished(), "the check ended without a place");
		tokio::task::yield_now().await;
	}
	tokio::time::advance(std::time::Duration::from_secs(60)).await;
	assert_eq!(request.await.expect("request"), StatusCode::GATEWAY_TIMEOUT);
	assert_eq!(world.state.dns_places_in_progress(), 1);
	drop(stuck);
	for _ in 0..5000 {
		if world.state.dns_places_in_progress() == 0 {
			return;
		}
		tokio::task::yield_now().await;
		std::thread::sleep(std::time::Duration::from_millis(1));
	}
	panic!("the place was not given back");
}

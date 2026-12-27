//! A password change ends what an OAuth access token had opened, over real
//! sockets: a plain request, the JMAP event source and the WebSocket.

use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::base::{keys, state_with_lifetimes};
use crate::api::ApiState;
use crate::api::tests::jmap_ws::revoke::{Client, serve};
use crate::test_support::sessions as live;

/// A token for `bob` carrying the credential mark the grants give it.
fn access_token(state: &ApiState) -> String {
	let authz = state.authz().expect("authz");
	let scopes = super::scopes::Scopes::parse("read").expect("scope");
	let mark = state
		.directory_snapshot()
		.and_then(|directory| directory.credential_mark("bob"));
	assert!(mark.is_some(), "bob has a credential mark");
	authz
		.issue_token(
			"bob",
			state.store().account_id("bob"),
			&scopes,
			&authz.random_code().expect("jti"),
			super::refresh::now(),
			mark,
		)
		.expect("token")
}

fn bob(dir: &std::path::Path) -> ApiState {
	let state = state_with_lifetimes(dir, &keys(), 3600, None);
	let directory = state.store().handle();
	state
		.with_directory(directory)
		.with_event_poll(live::TICK)
		.with_credential_tick(live::TICK)
}

#[tokio::test]
async fn a_change_of_password_refuses_an_access_token_on_an_open_connection() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = bob(dir.path());
	let token = access_token(&state);
	let mut stream = TcpStream::connect(serve(state.clone()).await)
		.await
		.expect("connect");
	let request = format!(
		"GET /jmap/session HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
	);

	stream.write_all(request.as_bytes()).await.expect("request");
	let before = live::read_until(&mut stream, "eventSourceUrl").await;
	assert!(before.starts_with("HTTP/1.1 200"), "{before}");

	live::new_password(state.store(), "bob");
	let started = std::time::Instant::now();
	stream.write_all(request.as_bytes()).await.expect("request");
	let after = live::read_until(&mut stream, "\r\n\r\n").await;
	assert!(after.contains("HTTP/1.1 401"), "{after}");
	eprintln!("ENDED oauth token: {} ms", started.elapsed().as_millis());
}

#[tokio::test]
async fn a_change_of_password_ends_an_event_source() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = bob(dir.path());
	let token = access_token(&state);
	let mut stream = TcpStream::connect(serve(state.clone()).await)
		.await
		.expect("connect");
	let request = format!(
		"GET /jmap/eventsource?types=*&closeafter=no&ping=0 HTTP/1.1\r\nHost: localhost\r\n\
		 Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
	);

	stream.write_all(request.as_bytes()).await.expect("request");
	let head = live::read_until(&mut stream, "\r\n\r\n").await;
	assert!(head.starts_with("HTTP/1.1 200"), "{head}");

	live::new_password(state.store(), "bob");
	live::until_closed(&mut stream, "jmap event source").await;
}

#[tokio::test]
async fn a_change_of_password_ends_an_idle_websocket() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = bob(dir.path());
	let token = access_token(&state);
	let addr = serve(state.clone()).await;
	let mut client = Client::connect(addr, &token).await.expect("upgrade");
	client
		.send(&json!({
			"@type": "Request",
			"id": "r1",
			"using": ["urn:ietf:params:jmap:core"],
			"methodCalls": [["Core/echo", {}, "c1"]],
		}))
		.await;
	assert_eq!(client.next_json().await["requestId"], "r1");

	live::new_password(state.store(), "bob");
	let started = std::time::Instant::now();
	let (opcode, payload) = client.next_within(live::LIMIT).await;
	assert_eq!(opcode, 8, "a close frame");
	assert_eq!(payload.get(..2), Some(&1008u16.to_be_bytes()[..]));
	assert!(String::from_utf8_lossy(&payload[2..]).contains("no longer valid"));
	assert_eq!(client.next_within(live::LIMIT).await.0, 0, "closed");
	eprintln!("ENDED jmap websocket: {} ms", started.elapsed().as_millis());
}

//! A JMAP WebSocket (RFC 8887) is authenticated once, at the upgrade, but can
//! stay open for hours. These tests open a real socket over loopback, take the
//! credential away underneath it (revoke the key, disable or remove the
//! account) and check that the next request is refused and the socket is
//! closed with 1008 (policy violation) instead of still answering.

use super::base::TOKEN;
use crate::api::{ApiState, router};
use crate::storage::FsSpool;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(super) const ANN: &str = "ann-ws-secret";
pub(super) const CAROL: &str = "carol-ws-secret";

/// `ann` (static) and `carol` (dynamic, so she can be disabled or removed),
/// each with a read/write key bound to the account.
pub(super) fn ws_state(
	dir: &std::path::Path,
) -> (
	ApiState,
	std::sync::Arc<crate::directory_store::AccountStore>,
) {
	let domains = vec!["example.org".to_string()];
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			vec![crate::config::Account {
				send: None,
				receive: None,
				display_name: None,
				name: "ann".to_string(),
				addresses: vec!["ann@example.org".to_string()],
				password_hash: Some("$argon2id$secret".to_string()),
				catch_all: Vec::new(),
				quota_bytes: None,
				forward: Vec::new(),
				forward_keep_local: true,
				allowed_protocols: None,
			}],
		)
		.expect("open store"),
	);
	store
		.add(crate::directory_store::DynamicAccount {
			credential_generation: 0,
			password_changed_at: None,
			rules: Default::default(),
			id: None,
			reset: None,
			rehashed: None,
			send: None,
			receive: None,
			display_name: None,
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: "$argon2id$secret".to_string(),
			scram: None,
			totp_secret: None,
			disabled: false,
			quota_bytes: None,
			allowed_protocols: None,
			forward: Vec::new(),
			catch_all: Vec::new(),
			save_sent: None,
		})
		.expect("add carol");
	// The keys are bound to the names, so they come after the accounts.
	let mut key_store = crate::api::ApiKeyStore::open(dir).expect("open key store");
	for (label, secret, account) in [("ann-key", ANN, "ann"), ("carol-key", CAROL, "carol")] {
		key_store
			.add(crate::api::api_keys::ApiKey {
				grants: Vec::new(),
				label: label.to_string(),
				hash: crate::api::api_keys::sha256_hash(secret),
				expires_at: None,
				ip_cidr: None,
				scopes: vec!["read".to_string(), "write".to_string()],
				domains: Vec::new(),
				account: Some(account.to_string()),
				auto_submitted: false,
				account_id: None,
			})
			.expect("add key");
	}
	drop(key_store);
	let state = ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		FsSpool::open(dir).expect("open spool"),
	)
	.with_directory(store.handle());
	(state, store)
}

/// Serve the API of `state` on a loopback port and return its address.
pub(in crate::api) async fn serve(state: ApiState) -> std::net::SocketAddr {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind loopback");
	let addr = listener.local_addr().expect("local addr");
	tokio::spawn(async move {
		axum::serve(listener, router(state)).await.ok();
	});
	addr
}

/// A minimal RFC 6455 client: enough to send masked text frames and read the
/// server's unmasked frames, so the test needs no WebSocket dependency.
pub(in crate::api) struct Client {
	stream: TcpStream,
}

impl Client {
	pub(in crate::api) async fn open(state: ApiState, token: &str) -> Client {
		let addr = serve(state).await;
		match Client::connect(addr, token).await {
			Ok(client) => client,
			Err(head) => panic!("upgrade refused: {head}"),
		}
	}

	/// Upgrade to a socket on `addr` as `token`, or the refusal's head.
	pub(in crate::api) async fn connect(
		addr: std::net::SocketAddr,
		token: &str,
	) -> Result<Client, String> {
		let mut stream = TcpStream::connect(addr).await.expect("connect");
		let handshake = format!(
			"GET /jmap/ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\n\
			 Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
			 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
			 Authorization: Bearer {token}\r\n\r\n"
		);
		stream
			.write_all(handshake.as_bytes())
			.await
			.expect("handshake");
		let mut head = Vec::new();
		while !head.ends_with(b"\r\n\r\n") {
			head.push(stream.read_u8().await.expect("handshake reply"));
		}
		let head = String::from_utf8_lossy(&head).into_owned();
		if !head.starts_with("HTTP/1.1 101") {
			return Err(head);
		}
		Ok(Client { stream })
	}

	pub(in crate::api) async fn send(&mut self, frame: &Value) {
		self.send_frame(0x1, frame.to_string().as_bytes()).await;
	}

	/// One masked frame with `opcode` (1 text, 2 binary) and `payload`, which
	/// must fit a 16-bit length.
	pub(in crate::api) async fn send_frame(&mut self, opcode: u8, payload: &[u8]) {
		let mask = [0x11u8, 0x22, 0x33, 0x44];
		let mut out = vec![0x80 | opcode];
		match payload.len() {
			len @ 0..=125 => out.push(0x80 | len as u8),
			len => {
				out.push(0x80 | 126);
				out.extend_from_slice(&(len as u16).to_be_bytes());
			}
		}
		out.extend_from_slice(&mask);
		out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
		self.stream.write_all(&out).await.expect("send frame");
	}

	/// One masked text frame of `len` octets of filler, written as a single
	/// frame with a 64-bit length, in the pieces a real peer would send.
	pub(in crate::api) async fn send_text_of(&mut self, len: usize) {
		let mask = [0x11u8, 0x22, 0x33, 0x44];
		let mut head = vec![0x81u8, 0x80 | 127];
		head.extend_from_slice(&(len as u64).to_be_bytes());
		head.extend_from_slice(&mask);
		self.stream.write_all(&head).await.ok();
		let piece: Vec<u8> = (0..65_536).map(|i| b' ' ^ mask[i % 4]).collect();
		let mut left = len;
		while left > 0 {
			let take = left.min(piece.len());
			// Every piece is a multiple of four octets except the last, so
			// the mask phase stays aligned.
			if self.stream.write_all(&piece[..take]).await.is_err() {
				return;
			}
			left -= take;
		}
	}

	/// The next frame's opcode and payload; opcode 0 (a continuation, which
	/// this server never sends) when the connection ended without one.
	pub(in crate::api) async fn next(&mut self) -> (u8, Vec<u8>) {
		self.next_within(Duration::from_secs(5)).await
	}

	/// [`Self::next`] with `wait` as the limit, for a test that runs on the
	/// paused runtime clock and waits out a long server timer.
	pub(in crate::api) async fn next_within(&mut self, wait: Duration) -> (u8, Vec<u8>) {
		tokio::time::timeout(wait, async {
			let Ok(first) = self.stream.read_u8().await else {
				return (0, Vec::new());
			};
			let len = match self.stream.read_u8().await.expect("frame length") & 0x7f {
				126 => u64::from(self.stream.read_u16().await.expect("length")),
				127 => self.stream.read_u64().await.expect("length"),
				len => u64::from(len),
			};
			let mut payload = vec![0; len as usize];
			self.stream
				.read_exact(&mut payload)
				.await
				.expect("frame payload");
			(first & 0x0f, payload)
		})
		.await
		.expect("no frame within the wait")
	}

	pub(in crate::api) async fn next_json(&mut self) -> Value {
		let (opcode, payload) = self.next().await;
		assert_eq!(opcode, 1, "expected a text frame");
		serde_json::from_slice(&payload).expect("frame is JSON")
	}
}

fn mailbox_get(account: &str, id: &str) -> Value {
	json!({
		"@type": "Request",
		"id": id,
		"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
		"methodCalls": [["Mailbox/get", { "accountId": account }, "c1"]],
	})
}

/// Send a request on a socket whose credential was just taken away and check
/// it is refused, with no method response, and the socket closes with 1008.
async fn assert_refused_and_closed(client: &mut Client, account: &str) {
	client.send(&mailbox_get(account, "after")).await;
	let reply = client.next_json().await;
	assert_eq!(
		reply["@type"], "RequestError",
		"request still answered: {}",
		reply["@type"]
	);
	assert_eq!(reply["type"], "urn:ietf:params:jmap:error:forbidden");
	assert_eq!(reply["requestId"], "after");
	assert!(reply.get("methodResponses").is_none());
	assert_policy_close(client).await;
}

/// The next frame is a close frame with code 1008.
async fn assert_policy_close(client: &mut Client) {
	let (opcode, payload) = client.next().await;
	assert_eq!(opcode, 8, "expected a close frame");
	assert_eq!(
		payload.get(..2),
		Some(&1008u16.to_be_bytes()[..]),
		"close code"
	);
}

/// Reread the key file and reload the set the server checks against.
fn reload_keys(dir: &std::path::Path, state: &ApiState) {
	let text = std::fs::read_to_string(dir.join("api_keys.toml")).expect("key file");
	state.api_keys().reload_from(&text).expect("reload keys");
}

/// Add a read/write key for `account` and load it.
fn add_key(dir: &std::path::Path, state: &ApiState, label: &str, secret: &str, account: &str) {
	let mut key_store = crate::api::ApiKeyStore::open(dir).expect("open key store");
	key_store
		.add(crate::api::api_keys::ApiKey {
			grants: Vec::new(),
			label: label.to_string(),
			hash: crate::api::api_keys::sha256_hash(secret),
			expires_at: None,
			ip_cidr: None,
			scopes: vec!["read".to_string(), "write".to_string()],
			domains: Vec::new(),
			account: Some(account.to_string()),
			auto_submitted: false,
			account_id: None,
		})
		.expect("add key");
	drop(key_store);
	reload_keys(dir, state);
}

/// Remove a key, as the CLI does, and load the new set.
fn revoke_key(dir: &std::path::Path, state: &ApiState, label: &str) {
	let mut key_store = crate::api::ApiKeyStore::open(dir).expect("open key store");
	key_store.remove(label).expect("remove key");
	drop(key_store);
	reload_keys(dir, state);
}

/// Open a socket as `token` and check a first request on `account` is served.
async fn open_and_check(state: ApiState, token: &str, account: &str) -> Client {
	let mut client = Client::open(state, token).await;
	client.send(&mailbox_get(account, "before")).await;
	let reply = client.next_json().await;
	assert_eq!(reply["@type"], "Response", "{reply}");
	assert_eq!(reply["methodResponses"][0][0], "Mailbox/get", "{reply}");
	client
}

#[tokio::test]
async fn revoking_the_key_closes_an_open_socket() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _store) = ws_state(dir.path());
	let mut client = open_and_check(state.clone(), ANN, "ann").await;

	revoke_key(dir.path(), &state, "ann-key");

	assert_refused_and_closed(&mut client, "ann").await;
}

/// A socket whose key was revoked ends on the next frame of any kind, and its
/// slot is released: with the cap full, a socket of the same account opened
/// with another key is refused, and admitted once the first one has ended.
async fn a_frame_of_any_kind_after_revocation_ends_the_socket_and_frees_its_slot(opcode: u8) {
	const ANN_SECOND: &str = "ann-ws-second-secret";
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _store) = ws_state(dir.path());
	add_key(dir.path(), &state, "ann-key-2", ANN_SECOND, "ann");
	let addr = serve(state.clone()).await;
	let mut first = Client::connect(addr, ANN).await.expect("first socket");
	let mut others = Vec::new();
	for _ in 1..crate::api::jmap::websocket::bounds::MAX_SOCKETS_PER_CALLER {
		others.push(
			Client::connect(addr, ANN)
				.await
				.expect("socket within the cap"),
		);
	}
	let Err(head) = Client::connect(addr, ANN_SECOND).await else {
		panic!("the cap must be full before the revocation");
	};
	assert!(head.starts_with("HTTP/1.1 429"), "{head}");

	revoke_key(dir.path(), &state, "ann-key");
	first.send_frame(opcode, &[]).await;

	assert_policy_close(&mut first).await;
	// A Ping is answered with a Pong (RFC 6455 section 5.5.2), which the
	// protocol layer may send after the close frame; nothing else may follow.
	let (mut end, payload) = first.next().await;
	if opcode == 0x9 && end == 0xA {
		assert!(payload.is_empty(), "the pong echoes the empty ping payload");
		(end, _) = first.next().await;
	}
	assert_eq!(end, 0, "the connection should end after the close frame");
	let admitted = Client::connect(addr, ANN_SECOND).await;
	assert!(admitted.is_ok(), "a freed slot should admit a socket");
	drop(others);
}

#[tokio::test]
async fn an_unsolicited_pong_after_revocation_ends_the_socket_and_frees_its_slot() {
	a_frame_of_any_kind_after_revocation_ends_the_socket_and_frees_its_slot(0xA).await;
}

#[tokio::test]
async fn a_ping_after_revocation_ends_the_socket_and_frees_its_slot() {
	a_frame_of_any_kind_after_revocation_ends_the_socket_and_frees_its_slot(0x9).await;
}

#[tokio::test]
async fn disabling_the_account_closes_an_open_socket() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, store) = ws_state(dir.path());
	let mut client = open_and_check(state, CAROL, "carol").await;

	store.set_disabled("carol", true).expect("disable carol");

	assert_refused_and_closed(&mut client, "carol").await;
}

#[tokio::test]
async fn removing_the_account_closes_an_open_socket() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, store) = ws_state(dir.path());
	let mut client = open_and_check(state, CAROL, "carol").await;

	store.remove("carol").expect("remove carol");

	assert_refused_and_closed(&mut client, "carol").await;
}

#[tokio::test]
async fn an_unchanged_credential_keeps_its_socket() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _store) = ws_state(dir.path());
	for (token, account) in [(ANN, "ann"), (TOKEN.as_str(), "ann")] {
		let mut client = open_and_check(state.clone(), token, account).await;
		client.send(&mailbox_get(account, "again")).await;
		let reply = client.next_json().await;
		assert_eq!(
			reply["@type"], "Response",
			"second request refused: {reply}"
		);
		assert_eq!(reply["requestId"], "again");
	}
}

//! The three SMTP listeners judge a sign-in as their own protocol: an app
//! password limited to one of them signs in there and on no other port, while
//! `submission` in the account's own list covers all three.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::AsyncWriteExt;

use super::super::tests_auth::{connector, reply};
use super::policy;
use crate::config::{ListenerKind, Protocol};
use crate::directory_store::{AccountStore, AppPassword, DynamicAccount};
use crate::smtp::server::{MessageSink, Server, TlsMode};
use crate::smtp::sink::MemorySink;
use crate::test_support::fixtures;

/// Port 25 (STARTTLS), 587 (STARTTLS) and 465 (implicit TLS), as `serve`
/// starts them.
const LISTENERS: [(ListenerKind, TlsMode); 3] = [
	(ListenerKind::Smtp, TlsMode::Opportunistic),
	(ListenerKind::Submission, TlsMode::Opportunistic),
	(ListenerKind::Submissions, TlsMode::Implicit),
];

/// `alice`, limited to `allowed` when given, with her password and one app
/// password limited to `protocols` when given.
fn store(
	allowed: Option<Vec<Protocol>>,
	protocols: Option<Vec<Protocol>>,
) -> (tempfile::TempDir, AccountStore) {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: crate::smtp::auth::tests::base::hash(fixtures::password()),
			allowed_protocols: allowed,
			..DynamicAccount::default()
		})
		.expect("add account");
	store
		.add_app_password(
			"alice",
			AppPassword {
				label: "device".to_string(),
				hash: crate::smtp::auth::tests::base::hash(fixtures::second_password()),
				number: 0,
				rotated_from: 0,
				expires_at: None,
				ip_cidr: None,
				save_sent: None,
				account_id: None,
				protocols,
				created_at: None,
			},
		)
		.expect("add app password");
	(dir, store)
}

/// The answer to `AUTH PLAIN` with `password` on a listener of `kind`, whose
/// server judges sign-ins as the protocol that kind maps to.
async fn auth_answer(
	store: AccountStore,
	kind: ListenerKind,
	mode: TlsMode,
	password: &str,
) -> String {
	let protocol = Protocol::try_from(kind).expect("a listener that authenticates");
	let sink = Arc::new(MemorySink::new());
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new("mail.example.org", sink as Arc<dyn MessageSink>)
		.with_directory(store.handle())
		.with_inbound_policy(policy("domains = [\"example.org\"]"))
		.with_auth_protocol(protocol)
		.with_tls(crate::tls::ReloadableAcceptor::new(acceptor), mode);
	let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
	let peer = Some("192.0.2.7".parse().expect("ip"));
	let task = tokio::spawn(async move { server.handle(server_stream, peer).await });
	let name =
		tokio_rustls::rustls::pki_types::ServerName::try_from("mail.example.org").expect("name");
	if mode == TlsMode::Opportunistic {
		assert!(reply(&mut client).await.starts_with("220 "));
		client
			.write_all(b"EHLO laptop.home.example\r\n")
			.await
			.expect("ehlo");
		let _ = reply(&mut client).await;
		client.write_all(b"STARTTLS\r\n").await.expect("starttls");
		assert!(reply(&mut client).await.starts_with("220 "));
	}
	let mut tls = connector(cert)
		.connect(name, client)
		.await
		.expect("handshake");
	if mode == TlsMode::Implicit {
		assert!(reply(&mut tls).await.starts_with("220 "));
	}
	tls.write_all(b"EHLO laptop.home.example\r\n")
		.await
		.expect("ehlo");
	let mut ehlo = String::new();
	while !ehlo.contains("250 ") {
		ehlo.push_str(&reply(&mut tls).await);
	}
	let plain = BASE64.encode(format!("\0alice\0{password}"));
	tls.write_all(format!("AUTH PLAIN {plain}\r\n").as_bytes())
		.await
		.expect("auth");
	let answer = reply(&mut tls).await;
	drop(tls);
	let _ = task.await;
	answer
}

/// Assert that `password` signs in on the listener of `own` only, among the
/// three SMTP listeners.
async fn assert_opens_only(protocols: Vec<Protocol>, password: &str, own: ListenerKind) {
	for (kind, mode) in LISTENERS {
		let (_dir, store) = store(None, Some(protocols.clone()));
		let answer = auth_answer(store, kind, mode, password).await;
		if kind == own {
			assert!(answer.starts_with("235 "), "{kind:?}: {answer}");
		} else {
			assert!(!answer.starts_with("235 "), "{kind:?}: {answer}");
		}
	}
}

#[tokio::test]
async fn an_app_password_limited_to_smtp_signs_in_on_port_25_only() {
	assert_opens_only(
		vec![Protocol::Smtp],
		fixtures::second_password(),
		ListenerKind::Smtp,
	)
	.await;
}

#[tokio::test]
async fn an_app_password_limited_to_submission_signs_in_on_port_587_only() {
	assert_opens_only(
		vec![Protocol::Submission],
		fixtures::second_password(),
		ListenerKind::Submission,
	)
	.await;
}

#[tokio::test]
async fn an_app_password_limited_to_submissions_signs_in_on_port_465_only() {
	assert_opens_only(
		vec![Protocol::Submissions],
		fixtures::second_password(),
		ListenerKind::Submissions,
	)
	.await;
}

/// Assert which of the three SMTP listeners, in the order of `LISTENERS`,
/// accept `password`.
async fn assert_accepted(
	allowed: Option<Vec<Protocol>>,
	protocols: Option<Vec<Protocol>>,
	password: &str,
	accepted: [bool; 3],
) {
	for ((kind, mode), expected) in LISTENERS.into_iter().zip(accepted) {
		let (_dir, store) = store(allowed.clone(), protocols.clone());
		let answer = auth_answer(store, kind, mode, password).await;
		assert_eq!(answer.starts_with("235 "), expected, "{kind:?}: {answer}");
	}
}

#[tokio::test]
async fn an_account_limited_to_submission_signs_in_on_ports_25_587_and_465() {
	assert_accepted(
		Some(vec![Protocol::Submission]),
		None,
		fixtures::password(),
		[true, true, true],
	)
	.await;
}

#[tokio::test]
async fn an_account_limited_to_submissions_signs_in_on_port_465_only() {
	assert_accepted(
		Some(vec![Protocol::Submissions]),
		None,
		fixtures::password(),
		[false, false, true],
	)
	.await;
}

#[tokio::test]
async fn the_account_list_and_the_app_password_list_intersect() {
	assert_accepted(
		Some(vec![Protocol::Submission]),
		Some(vec![Protocol::Submissions]),
		fixtures::second_password(),
		[false, false, true],
	)
	.await;
	assert_accepted(
		Some(vec![Protocol::Submissions]),
		Some(vec![Protocol::Submission]),
		fixtures::second_password(),
		[false, false, false],
	)
	.await;
}

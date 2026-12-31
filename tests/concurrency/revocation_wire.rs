//! Sign-in clients and listeners for the withdrawal case: IMAP, POP3,
//! submission and the API, all started on one store and one key set.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine;
use epistle::api::api_keys::sha256_hash;
use epistle::api::{ApiKey, ApiKeySet, ApiKeyStore, ApiState};
use epistle::config::Protocol;
use epistle::directory_store::{AccountStore, AppPassword, DynamicAccount};
use epistle::smtp::server::Server;
use epistle::smtp::sink::MemorySink;
use epistle::storage::FsSpool;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower::ServiceExt;

use super::support::{DEADLINE, Listener, Tls, TlsStream};
use super::wire;

pub const ACCOUNT: &str = "tester";
pub const DOMAIN: &str = "epistle.test";
pub const KEY_LABEL: &str = "tester-key";
pub const IMAP_OK: &str = "L OK LOGIN completed\r\n";
pub const IMAP_REFUSED: &str = "L NO [AUTHENTICATIONFAILED] LOGIN failed\r\n";
pub const POP3_REFUSED: &str = "-ERR [AUTH] authentication failed\r\n";
pub const SMTP_OK: &str = "235 2.7.0 authentication successful\r\n";
pub const SMTP_REFUSED: &str = "535 5.7.8 authentication credentials invalid\r\n";
const APP_LABEL: &str = "phone";
const LIMIT: usize = 64 * 1024;

static APP_SECRET: LazyLock<String> =
	LazyLock::new(|| format!("Ap2!{}", uuid::Uuid::new_v4().simple()));
static KEY_SECRET: LazyLock<String> =
	LazyLock::new(|| format!("key-{}", uuid::Uuid::new_v4().simple()));

/// The app password of the account, minted when the test starts.
pub fn app_secret() -> &'static str {
	APP_SECRET.as_str()
}

/// The API key of the account, minted when the test starts.
pub fn key_secret() -> &'static str {
	KEY_SECRET.as_str()
}

/// TLS for the implicit and STARTTLS mail listeners, whose certificate names
/// `mail.epistle.test`.
pub struct MailTls {
	pub acceptor: TlsAcceptor,
	pub connector: TlsConnector,
}

impl MailTls {
	pub fn new() -> Self {
		epistle::tls::ensure_crypto_provider();
		let cert = rcgen::generate_simple_self_signed(vec!["mail.epistle.test".into()])
			.expect("self-signed certificate");
		let acceptor = epistle::tls::acceptor_from_pem(
			cert.cert.pem().as_bytes(),
			cert.signing_key.serialize_pem().as_bytes(),
		)
		.expect("TLS acceptor");
		let mut roots = RootCertStore::empty();
		roots
			.add(cert.cert.der().clone())
			.expect("trust certificate");
		let config = ClientConfig::builder()
			.with_root_certificates(roots)
			.with_no_client_auth();
		Self {
			acceptor,
			connector: TlsConnector::from(Arc::new(config)),
		}
	}
}

/// One account with a password and an app password, one API key bound to it,
/// and a listener for each protocol. The key set is the one the API reads, so
/// a reload of the key file reaches the API.
pub struct Fixture {
	pub root: tempfile::TempDir,
	pub store: Arc<AccountStore>,
	pub keys: Arc<ApiKeySet>,
	pub api: Router,
	pub mail: MailTls,
	pub tls: Tls,
	pub smtp: Listener,
	pub imap: SocketAddr,
	pub pop3: SocketAddr,
	_imap: wire::AbortOnDrop,
	_pop3: wire::AbortOnDrop,
}

impl Fixture {
	pub async fn start() -> Self {
		let root = tempfile::tempdir().expect("data dir");
		let store = Arc::new(
			AccountStore::open(root.path(), vec![DOMAIN.into()], HashMap::new(), vec![])
				.expect("open store"),
		);
		let password_hash =
			epistle::smtp::auth::hash_password(&wire::PASSWORD).expect("password hash");
		store
			.add(DynamicAccount {
				name: ACCOUNT.into(),
				addresses: vec![format!("{ACCOUNT}@{DOMAIN}")],
				password_hash,
				..DynamicAccount::default()
			})
			.expect("add account");
		let app_hash = epistle::smtp::auth::hash_password(app_secret()).expect("app password hash");
		store
			.add_app_password(
				ACCOUNT,
				AppPassword {
					number: 0,
					rotated_from: 0,
					label: APP_LABEL.into(),
					hash: app_hash,
					expires_at: None,
					ip_cidr: None,
					save_sent: None,
					account_id: None,
					protocols: None,
					created_at: None,
				},
			)
			.expect("add app password");
		let mut key_store = ApiKeyStore::open(root.path()).expect("key store");
		key_store
			.add(ApiKey {
				grants: Vec::new(),
				label: KEY_LABEL.into(),
				hash: sha256_hash(key_secret()),
				expires_at: None,
				ip_cidr: None,
				scopes: vec!["read".into(), "write".into(), "send".into()],
				domains: Vec::new(),
				account: Some(ACCOUNT.into()),
				auto_submitted: false,
				account_id: None,
			})
			.expect("add API key");
		drop(key_store);
		let keys = Arc::new(ApiKeySet::open(root.path()).expect("API key set"));
		std::fs::create_dir_all(root.path().join("accounts").join(ACCOUNT).join("new"))
			.expect("account inbox");

		let admin = sha256_hash(&uuid::Uuid::new_v4().simple().to_string());
		let state = ApiState::new(
			&admin,
			root.path().to_path_buf(),
			vec![DOMAIN.into()],
			Arc::clone(&store),
			FsSpool::open(root.path()).expect("spool"),
		)
		.with_directory(store.handle())
		.with_api_keys(Arc::clone(&keys));
		let api = epistle::api::router(state);

		let mail = MailTls::new();
		let tls = Tls::new();
		let smtp = Listener::start(
			tls.server(
				Server::new("mx.epistle.test", Arc::new(MemorySink::new()))
					.with_directory(store.handle())
					.with_auth_protocol(Protocol::Submission),
			),
		)
		.await;

		let imap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind IMAP");
		let imap = imap_listener.local_addr().expect("IMAP address");
		let imap_server = epistle::imap::server::Server::new(
			"mail.epistle.test",
			root.path().to_path_buf(),
			store.handle(),
			mail.acceptor.clone(),
			epistle::imap::server::TlsMode::StartTls,
		)
		.with_auth_protocol(Protocol::Imap);
		let imap_task = tokio::spawn(Arc::new(imap_server).serve(imap_listener));

		let pop3_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind POP3");
		let pop3 = pop3_listener.local_addr().expect("POP3 address");
		let pop3_server = epistle::pop3::server::Server::new(
			root.path().to_path_buf(),
			store.handle(),
			mail.acceptor.clone(),
		);
		let pop3_task = tokio::spawn(Arc::new(pop3_server).serve(pop3_listener));

		Self {
			root,
			store,
			keys,
			api,
			mail,
			tls,
			smtp,
			imap,
			pop3,
			_imap: wire::AbortOnDrop(imap_task.abort_handle()),
			_pop3: wire::AbortOnDrop(pop3_task.abort_handle()),
		}
	}
}

async fn tcp(addr: SocketAddr) -> TcpStream {
	let stream = timeout(DEADLINE, TcpStream::connect(addr))
		.await
		.expect("connect deadline")
		.expect("connect");
	stream.set_nodelay(true).expect("TCP_NODELAY");
	stream
}

async fn upgrade(connector: &TlsConnector, tcp: TcpStream) -> TlsStream {
	let name = ServerName::try_from("mail.epistle.test").expect("server name");
	timeout(DEADLINE, connector.connect(name, tcp))
		.await
		.expect("TLS deadline")
		.expect("TLS handshake")
}

/// An IMAP connection accepted and upgraded with STARTTLS, not yet logged in.
pub async fn imap_upgraded(addr: SocketAddr, connector: &TlsConnector) -> TlsStream {
	let mut tcp = tcp(addr).await;
	let greeting = wire::line(&mut tcp)
		.await
		.expect("IMAP greeting")
		.expect("IMAP open");
	assert!(greeting.starts_with("* OK [CAPABILITY "), "{greeting:?}");
	wire::send(&mut tcp, b"T STARTTLS\r\n").await;
	wire::expect(&mut tcp, "T OK begin TLS now\r\n").await;
	upgrade(connector, tcp).await
}

/// The reply to one LOGIN on an upgraded IMAP connection.
pub async fn imap_login(stream: &mut TlsStream, password: &str) -> String {
	wire::send(
		stream,
		format!("L LOGIN {ACCOUNT} {password}\r\n").as_bytes(),
	)
	.await;
	wire::line(stream)
		.await
		.expect("LOGIN reply")
		.expect("LOGIN open")
}

/// Prove that a logged-in IMAP session still answers a command.
pub async fn imap_noop(stream: &mut TlsStream) {
	wire::send(stream, b"N NOOP\r\n").await;
	wire::expect(stream, "N OK NOOP completed\r\n").await;
}

/// The line that ends an IMAP session whose account was withdrawn.
pub const IMAP_WITHDRAWN: &str = "* BYE account no longer available\r\n";
/// The line that ends a POP3 session whose account was withdrawn.
pub const POP3_WITHDRAWN: &str = "-ERR account no longer available\r\n";
/// The line that ends a submission session whose account was withdrawn.
pub const SMTP_WITHDRAWN: &str = "421 4.7.0 account no longer available\r\n";

#[derive(Clone, Copy)]
pub enum Front {
	Imap,
	Pop3,
	Submission,
	Api,
}

impl Front {
	pub fn name(self) -> &'static str {
		match self {
			Front::Imap => "IMAP",
			Front::Pop3 => "POP3",
			Front::Submission => "submission",
			Front::Api => "API",
		}
	}
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
	Admitted,
	Refused,
	Withdrawn,
	Broken,
}

pub fn login_answer(front: Front, reply: &str) -> Answer {
	let (ok, refused, withdrawn) = match front {
		Front::Imap => (
			reply == IMAP_OK,
			reply == IMAP_REFUSED,
			reply == IMAP_WITHDRAWN,
		),
		Front::Pop3 => (
			reply.starts_with("+OK"),
			reply == POP3_REFUSED,
			reply == POP3_WITHDRAWN,
		),
		Front::Submission => (
			reply == SMTP_OK,
			reply == SMTP_REFUSED,
			reply == SMTP_WITHDRAWN,
		),
		Front::Api => return Answer::Broken,
	};
	match (ok, refused, withdrawn) {
		(true, _, _) => Answer::Admitted,
		(_, true, _) => Answer::Refused,
		(_, _, true) => Answer::Withdrawn,
		_ => Answer::Broken,
	}
}

pub fn api_answer(status: StatusCode, body: &[u8]) -> Answer {
	if api_admitted(status, body) {
		Answer::Admitted
	} else if status != StatusCode::OK {
		Answer::Refused
	} else {
		Answer::Broken
	}
}

/// Send `command` on a session that signed in. The answer is `ok`, which keeps
/// the session open, or `withdrawn` followed by the close. The withdrawn answer
/// is only right when a change that withdraws this access has begun, which the
/// caller judges. Returns true when the session was ended by the withdrawal.
pub async fn answer_after_sign_in(
	stream: &mut TlsStream,
	command: &[u8],
	ok: &str,
	withdrawn: &str,
) -> bool {
	wire::send(stream, command).await;
	let reply = wire::line(stream)
		.await
		.expect("reply after sign-in")
		.expect("connection open");
	if reply == ok {
		return false;
	}
	assert_eq!(
		reply, withdrawn,
		"a signed-in session answered neither its reply nor the withdrawal"
	);
	wire::closed(stream).await;
	true
}

/// A POP3 connection on implicit TLS, past its greeting, not yet logged in.
pub async fn pop3_connect(addr: SocketAddr, connector: &TlsConnector) -> TlsStream {
	let mut stream = upgrade(connector, tcp(addr).await).await;
	wire::expect(&mut stream, "+OK POP3 ready\r\n").await;
	stream
}

/// The reply to PASS after USER, on a POP3 connection.
pub async fn pop3_login(stream: &mut TlsStream, password: &str) -> String {
	wire::send(stream, format!("USER {ACCOUNT}\r\n").as_bytes()).await;
	wire::expect(stream, "+OK send PASS\r\n").await;
	wire::send(stream, format!("PASS {password}\r\n").as_bytes()).await;
	wire::line(stream)
		.await
		.expect("PASS reply")
		.expect("PASS open")
}

/// The reply to AUTH PLAIN on a submission connection after STARTTLS.
pub async fn submission_login(stream: &mut TlsStream, password: &str) -> String {
	let credentials =
		base64::engine::general_purpose::STANDARD.encode(format!("\0{ACCOUNT}\0{password}"));
	wire::send(stream, format!("AUTH PLAIN {credentials}\r\n").as_bytes()).await;
	wire::line(stream)
		.await
		.expect("AUTH reply")
		.expect("AUTH open")
}

/// The status and body of one JMAP call made with a bearer key.
pub async fn api_call(app: &Router, token: &str) -> (StatusCode, Vec<u8>) {
	let request = Request::builder()
		.method("POST")
		.uri("/jmap/api")
		.header("authorization", format!("Bearer {token}"))
		.header("content-type", "application/json")
		.extension(ConnectInfo(
			"192.0.2.10:1234".parse::<SocketAddr>().expect("peer"),
		))
		.body(Body::from(
			r#"{"methodCalls":[["Core/echo",{"alive":true},"probe"]]}"#,
		))
		.expect("API request");
	let response = timeout(DEADLINE, app.clone().oneshot(request))
		.await
		.expect("API deadline")
		.expect("router response");
	let status = response.status();
	let body = to_bytes(response.into_body(), LIMIT)
		.await
		.expect("bounded response")
		.to_vec();
	(status, body)
}

/// Whether an API reply is a completed JMAP call.
pub fn api_admitted(status: StatusCode, body: &[u8]) -> bool {
	status == StatusCode::OK && String::from_utf8_lossy(body).contains("Core/echo")
}

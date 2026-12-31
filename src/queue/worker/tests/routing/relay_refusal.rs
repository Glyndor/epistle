//! A relay that refuses the server: the queued mail waits and leaves once the
//! relay takes it, and a refused `AUTH` holds the relay.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;

use super::super::base::DownConnector;
use super::*;
use crate::config::{OutboundTls, Transport, TransportKind};
use crate::queue::backoff::Holds;
use crate::queue::destination::Destination;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MemorySink, MessageSink};
use crate::storage::{RecipientState, RecipientStatus};

const PASSWORD: &str = "s3cret-pass";
pub(super) const REFUSED: &str = "535 5.7.8 authentication rejected for s3cret-pass";
pub(super) const ACCEPTED: &str = "235 2.7.0 ok";

/// How the relay answers, and what it has seen.
#[derive(Default)]
pub(super) struct Answers {
	greeting: String,
	pub(super) auth: String,
	auth_attempts: usize,
	pub(super) delivered: usize,
	/// The command that is read and never answered.
	stall: Option<&'static str>,
	listener: Option<tokio::task::JoinHandle<()>>,
}

pub(super) type Relay = Arc<Mutex<Answers>>;

fn acceptor() -> TlsAcceptor {
	let certified =
		rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).expect("certificate");
	let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).expect("key");
	crate::queue::client::TEST_ROOTS
		.with(|roots| roots.borrow_mut().push(certified.cert.der().clone()));
	crate::tls::ensure_crypto_provider();
	let config = ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![certified.cert.der().clone()], key)
		.expect("server config");
	TlsAcceptor::from(Arc::new(config))
}

/// One session: plaintext up to STARTTLS, then AUTH and the transaction.
async fn serve(stream: TcpStream, relay: Relay, acceptor: TlsAcceptor) {
	let mut plain = BufReader::new(stream);
	let greeting = relay.lock().expect("relay").greeting.clone();
	let hello = format!("{greeting}\r\n");
	if plain.get_mut().write_all(hello.as_bytes()).await.is_err() || !greeting.starts_with("220") {
		return;
	}
	let mut line = String::new();
	for reply in [&b"250-relay\r\n250 STARTTLS\r\n"[..], b"220 go ahead\r\n"] {
		line.clear();
		if plain.read_line(&mut line).await.unwrap_or(0) == 0
			|| plain.get_mut().write_all(reply).await.is_err()
		{
			return;
		}
	}
	let Ok(stream) = acceptor.accept(plain.into_inner()).await else {
		return;
	};
	let mut tls = BufReader::new(stream);
	let mut in_data = false;
	loop {
		line.clear();
		if tls.read_line(&mut line).await.unwrap_or(0) == 0 {
			return;
		}
		let command = line.trim_end();
		let stall = relay.lock().expect("relay").stall;
		if stall.is_some_and(|verb| !in_data && command.starts_with(verb)) {
			if command.starts_with("AUTH ") {
				relay.lock().expect("relay").auth_attempts += 1;
			}
			std::future::pending::<()>().await;
		}
		let reply = if in_data {
			if command != "." {
				continue;
			}
			in_data = false;
			relay.lock().expect("relay").delivered += 1;
			"250 2.0.0 queued".to_string()
		} else if command.starts_with("AUTH ") {
			let mut answers = relay.lock().expect("relay");
			answers.auth_attempts += 1;
			answers.auth.clone()
		} else if command == "DATA" {
			in_data = true;
			"354 go ahead".to_string()
		} else if command == "QUIT" {
			"221 2.0.0 bye".to_string()
		} else {
			"250 ok".to_string()
		};
		let reply = format!("{reply}\r\n");
		if tls.get_mut().write_all(reply.as_bytes()).await.is_err() {
			return;
		}
	}
}

pub(super) async fn start(greeting: &str, auth: &str) -> (u16, Relay) {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("address").port();
	let relay: Relay = Arc::new(Mutex::new(Answers {
		greeting: greeting.into(),
		auth: auth.into(),
		..Answers::default()
	}));
	listen(listener, &relay);
	(port, relay)
}

fn listen(listener: TcpListener, relay: &Relay) {
	let (answers, acceptor) = (Arc::clone(relay), acceptor());
	let task = tokio::spawn(async move {
		while let Ok((stream, _)) = listener.accept().await {
			tokio::spawn(serve(stream, Arc::clone(&answers), acceptor.clone()));
		}
	});
	relay.lock().expect("relay").listener = Some(task);
}

/// Queue a message for bob and return the second after the one it was
/// stored in.
pub(super) fn queue(spool: &FsSpool, body: &str) -> u64 {
	let id = spool
		.store(
			&AcceptedMessage {
				reverse_path: "alice@sender.example".into(),
				recipients: vec!["bob@remote.example".to_string()],
				data: format!("Subject: hi\r\n\r\n{body}\r\n").into_bytes(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			None,
			&BTreeMap::new(),
		)
		.expect("store");
	id.get_timestamp().expect("v7").to_unix().0 + 1
}

pub(super) fn rule(port: u16, login: bool) -> Transport {
	Transport {
		account: None,
		domain: None,
		kind: TransportKind::Relay,
		host: Some("127.0.0.1".into()),
		port: Some(port),
		starttls: None,
		tls: None,
		username: login.then(|| "mailer".to_string()),
		password: login.then(|| PASSWORD.to_string()),
		socks_proxy: None,
		enabled: true,
	}
}

/// A worker over `messages` queued messages, all sent through `rule`, its
/// clock just after the last one, with its bounce sink and that time.
pub(super) fn worker(
	dir: &std::path::Path,
	rule: Transport,
	messages: usize,
) -> (Worker, Arc<MemorySink>, u64) {
	let spool = FsSpool::open(dir).expect("spool");
	let mut now = 0;
	for _ in 0..messages {
		now = now.max(queue(&spool, "body"));
	}
	let bounces = Arc::new(MemorySink::new());
	let mut worker = Worker::new(spool, Arc::new(DownConnector), "mail.sender.example")
		.with_transports(vec![rule])
		.with_outbound_tls(OutboundTls::Opportunistic)
		.with_bounce_sink(bounces.clone() as Arc<dyn MessageSink>);
	worker.set_jitter(|| 1.0);
	worker.set_now(now);
	(worker, bounces, now)
}

pub(super) fn states(worker: &Worker) -> Vec<RecipientState> {
	worker
		.spool
		.list()
		.expect("list")
		.into_iter()
		.map(|id| worker.spool.load_envelope(id).expect("envelope"))
		.map(|envelope| envelope.recipient_state("bob@remote.example"))
		.collect()
}

#[tokio::test]
async fn a_refused_password_defers_and_the_mail_leaves_once_accepted() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let rule = rule(port, true);
	let held = Destination::relay(&rule.hold_name());
	let dir = tempfile::tempdir().expect("tempdir");
	let (worker, bounces, now) = worker(dir.path(), rule, 1);

	assert_eq!(worker.pass().await.expect("pass"), 0);

	let state = states(&worker).remove(0);
	assert_eq!(state.status, RecipientStatus::Pending);
	assert_eq!(
		state.last_error.as_deref(),
		Some("relay authentication failed: 535 5.7.8")
	);
	let holds = Holds::read(&worker.spool).expect("holds");
	assert_eq!(
		holds.held(&held, now).map(|hold| hold.until),
		Some(now + 60)
	);
	assert!(
		holds
			.held(&Destination::domain("remote.example"), now)
			.is_none(),
		"the fault is the relay's, not the domain's"
	);

	relay.lock().expect("relay").auth = ACCEPTED.into();
	worker.set_now(now + 60);
	assert_eq!(worker.pass().await.expect("pass"), 1);

	assert!(worker.spool.list().expect("list").is_empty());
	assert_eq!(relay.lock().expect("relay").delivered, 1);
	assert!(bounces.messages().is_empty());
}

#[tokio::test]
async fn a_refused_greeting_defers_and_the_mail_leaves_once_accepted() {
	let (port, relay) = start("554 5.3.2 no service", ACCEPTED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let (worker, bounces, _) = worker(dir.path(), rule(port, false), 1);

	assert_eq!(worker.pass().await.expect("pass"), 0);

	let state = states(&worker).remove(0);
	assert_eq!(state.status, RecipientStatus::Pending);
	assert_eq!(
		state.last_error.as_deref(),
		Some("relay greeting failed: 554 5.3.2 no service")
	);
	assert_eq!(state.auth_relay, None, "only a refused AUTH holds a relay");

	relay.lock().expect("relay").greeting = "220 relay ready".into();
	worker.set_now(state.next_attempt);
	assert_eq!(worker.pass().await.expect("pass"), 1);

	assert_eq!(relay.lock().expect("relay").delivered, 1);
	assert!(bounces.messages().is_empty());
}

#[tokio::test]
async fn queued_mail_does_not_try_the_same_credentials_once_each() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let (worker, bounces, now) = worker(dir.path(), rule(port, true), 20);

	worker.pass().await.expect("pass");

	let first = relay.lock().expect("relay").auth_attempts;
	assert!((1..=2).contains(&first), "per-domain cap, not 20: {first}");
	let waiting = states(&worker);
	assert_eq!(waiting.len(), 20);
	assert!(waiting.iter().all(|state| {
		state.status == RecipientStatus::Pending && state.next_attempt == now + 60
	}));

	worker.set_now(now + 60);
	worker.pass().await.expect("pass");

	assert_eq!(
		relay.lock().expect("relay").auth_attempts,
		first + 1,
		"one session finds out whether the relay still refuses"
	);
	assert!(
		states(&worker)
			.iter()
			.all(|state| state.next_attempt >= now + 120),
		"the others wait out the probe instead of looking again every second"
	);
	assert!(bounces.messages().is_empty());
}

#[tokio::test]
async fn a_probe_that_gets_through_releases_all_the_mail_waiting_for_the_relay() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let (worker, bounces, now) = worker(dir.path(), rule(port, true), 20);
	worker.pass().await.expect("pass");

	relay.lock().expect("relay").auth = ACCEPTED.into();
	worker.set_now(now + 60);
	// What waited while the probe ran is due again in the next pass.
	worker.pass().await.expect("pass");
	worker.pass().await.expect("pass");

	assert!(worker.spool.list().expect("list").is_empty());
	assert_eq!(relay.lock().expect("relay").delivered, 20);
	assert!(bounces.messages().is_empty());
}

#[test]
fn rules_with_their_own_accounts_on_one_smarthost_are_held_apart() {
	let mut ann = rule(587, true);
	ann.account = Some("ann".into());
	assert_eq!(ann.hold_name(), "127.0.0.1:587 account=ann");
	assert_eq!(rule(587, true).hold_name(), "127.0.0.1:587");
}

#[tokio::test]
async fn a_probe_that_cannot_connect_keeps_the_hold_as_it_was() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let rule = rule(port, true);
	let held = Destination::relay(&rule.hold_name());
	let (worker, bounces, now) = worker(dir.path(), rule, 2);
	worker.pass().await.expect("pass");
	let refused = relay.lock().expect("relay").auth_attempts;
	let listener = relay.lock().expect("relay").listener.take().expect("task");
	listener.abort();
	let _ = listener.await;

	worker.set_now(now + 60);
	worker.pass().await.expect("pass");

	let holds = Holds::read(&worker.spool).expect("holds");
	let hold = holds.recorded(&held).expect("the hold stays");
	assert_eq!((hold.until, hold.deferrals), (now + 120, 1));

	let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
	listen(listener, &relay);
	queue(&worker.spool, "later");
	worker.set_now(now + 61);
	worker.pass().await.expect("pass");

	assert_eq!(relay.lock().expect("relay").auth_attempts, refused);
	let waiting = states(&worker);
	assert_eq!(waiting.len(), 3);
	assert!(waiting.iter().all(|state| {
		state.status == RecipientStatus::Pending
			&& state.auth_relay.is_some()
			&& state.next_attempt >= now + 120
	}));
	assert!(bounces.messages().is_empty());
}

#[tokio::test]
async fn an_accepted_password_releases_the_mail_even_when_mail_is_not_sent() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	// The relay does not offer 8BITMIME, so this one stops before MAIL.
	let spool = FsSpool::open(dir.path()).expect("spool");
	queue(&spool, "caf\u{e9}");
	let (worker, _, now) = worker(dir.path(), rule(port, true), 2);
	worker.pass().await.expect("pass");
	postpone_all_but_one(&worker, now + 600);

	relay.lock().expect("relay").auth = ACCEPTED.into();
	worker.set_now(now + 60);
	worker.pass().await.expect("pass");
	worker.pass().await.expect("pass");

	assert!(worker.spool.list().expect("list").is_empty());
	assert_eq!(relay.lock().expect("relay").delivered, 2);
}

#[tokio::test]
async fn the_auth_argument_a_relay_repeats_is_never_stored() {
	use base64::Engine;
	let token = base64::engine::general_purpose::STANDARD.encode(format!("\0mailer\0{PASSWORD}"));
	let (port, _relay) = start("220 relay ready", &format!("535 5.7.8 rejected {token}")).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let (worker, _, _) = worker(dir.path(), rule(port, true), 1);

	worker.pass().await.expect("pass");

	assert_eq!(
		states(&worker).remove(0).last_error.as_deref(),
		Some("relay authentication failed: 535 5.7.8")
	);
}

/// Leave the oldest message as the one whose refusal holds the relay, and
/// make the others wait for it until `until` with no attempt of their own.
fn postpone_all_but_one(worker: &Worker, until: u64) {
	let mut ids = worker.spool.list().expect("list");
	ids.sort();
	for (index, id) in ids.into_iter().enumerate() {
		worker
			.spool
			.update_envelope(id, |envelope| {
				let mut state = envelope.recipient_state("bob@remote.example");
				if index == 0 {
					state.throttled = 1;
				} else {
					state.throttled = 0;
					state.next_attempt = until;
				}
				envelope.set_recipient_state("bob@remote.example", state);
				envelope.settle();
			})
			.expect("later");
	}
}

#[tokio::test]
async fn a_probe_that_runs_out_of_time_before_auth_is_answered_holds_again() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let rule = rule(port, true);
	let held = Destination::relay(&rule.hold_name());
	let (mut worker, bounces, now) = worker(dir.path(), rule, 2);
	worker.pass().await.expect("pass");
	let refused = relay.lock().expect("relay").auth_attempts;
	relay.lock().expect("relay").stall = Some("AUTH ");
	worker.attempt_limit = std::time::Duration::from_secs(2);

	worker.set_now(now + 60);
	worker.pass().await.expect("pass");
	worker.set_now(now + 61);
	worker.pass().await.expect("pass");

	assert_eq!(relay.lock().expect("relay").auth_attempts, refused + 1);
	let holds = Holds::read(&worker.spool).expect("holds");
	let hold = holds.recorded(&held).expect("the hold stays");
	assert_eq!((hold.until, hold.deferrals), (now + 120, 1));
	assert!(states(&worker).iter().all(|state| {
		state.status == RecipientStatus::Pending && state.next_attempt >= now + 120
	}));
	assert!(bounces.messages().is_empty());
}

#[tokio::test]
async fn a_session_that_stalls_after_auth_still_releases_the_relay() {
	let (port, relay) = start("220 relay ready", REFUSED).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let (mut worker, _, now) = worker(dir.path(), rule(port, true), 2);
	worker.pass().await.expect("pass");
	postpone_all_but_one(&worker, now + 600);
	{
		let mut answers = relay.lock().expect("relay");
		answers.auth = ACCEPTED.into();
		answers.stall = Some("MAIL ");
	}
	worker.attempt_limit = std::time::Duration::from_secs(2);

	worker.set_now(now + 60);
	worker.pass().await.expect("pass");

	let waiting = states(&worker);
	assert!(waiting.iter().all(|state| state.auth_relay.is_none()));
	assert!(waiting.iter().any(|state| state.next_attempt == now + 60));
}

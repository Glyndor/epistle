//! The pure parts of the reputation routes: the domain a path names and the
//! shape of one tally.

use super::*;

#[test]
fn a_path_domain_is_lower_cased() {
	assert_eq!(domain_of("Example.ORG").expect("domain"), "example.org");
}

#[test]
fn a_sender_address_is_not_a_domain_path() {
	assert!(domain_of("alice@example.org").is_err());
	assert!(domain_of("").is_err());
}

#[test]
fn a_tally_is_shown_with_its_counts_and_last_write() {
	let entry = Entry {
		scope: "domain".to_owned(),
		value: "example.org".to_owned(),
		ham: 4,
		spam: 2,
		last_seen: 0,
	};
	let value = entry_json(&entry);
	assert_eq!(value["scope"], "domain");
	assert_eq!(value["value"], "example.org");
	assert_eq!(value["ham"], 4);
	assert_eq!(value["spam"], 2);
	assert!(value["last_seen"].is_string());
}

#[tokio::test(start_paused = true)]
async fn a_read_stalled_past_the_wait_answers_unavailable() {
	let stalled = std::future::pending::<Result<u32, sqlx::Error>>();
	let error = read_within(stalled).await.expect_err("a stalled read");
	assert_eq!(error.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_read_answered_within_the_wait_is_passed_on() {
	let answered = read_within(async { Ok::<u32, sqlx::Error>(7) }).await;
	assert_eq!(answered.expect("the read"), 7);
}

#[test]
fn a_second_reset_while_one_runs_is_answered_unavailable() {
	let slot = tokio::sync::Semaphore::const_new(1);
	let first = take_slot(&slot).expect("the first reset takes the slot");
	let Err(error) = take_slot(&slot) else {
		panic!("a second reset must not run beside the first");
	};
	assert_eq!(error.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
	drop(first);
	assert!(
		take_slot(&slot).is_ok(),
		"the slot is free once the reset ends"
	);
}

/// A database that accepts the connection and never answers it: every reset
/// waits on it until a deadline of the reset answers.
fn silent_database() -> (std::net::TcpListener, sqlx::PgPool) {
	let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
	let port = listener.local_addr().expect("address").port();
	let pool = sqlx::PgPool::connect_lazy(&format!("postgres://reset:reset@127.0.0.1:{port}/none"))
		.expect("lazy pool");
	(listener, pool)
}

fn reset_world(pool: sqlx::PgPool) -> (tempfile::TempDir, crate::api::ApiState) {
	use crate::api::api_keys::{ApiKey, ApiKeySet, sha256_hash};
	use std::collections::HashMap;
	use std::sync::Arc;

	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let mut keys = crate::api::ApiKeyStore::open(&data_dir).expect("key store");
	keys.add(ApiKey {
		label: "admin".to_string(),
		hash: sha256_hash(ADMIN),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["manage:read".to_string(), "manage:write".to_string()],
		grants: Vec::new(),
		domains: Vec::new(),
		account: None,
		auto_submitted: false,
		account_id: None,
	})
	.expect("add key");
	drop(keys);
	let domains = vec!["example.org".to_string()];
	let accounts = Arc::new(
		crate::directory_store::AccountStore::open(
			&data_dir,
			domains.clone(),
			HashMap::new(),
			Vec::new(),
		)
		.expect("store"),
	);
	let keyset = Arc::new(ApiKeySet::open(&data_dir).expect("key set"));
	let state = crate::api::ApiState::new(
		&crate::smtp::auth::tests::base::hash(crate::api::tests::base::TOKEN.as_str()),
		data_dir.clone(),
		domains,
		accounts.clone(),
		crate::storage::FsSpool::open(&data_dir).expect("spool"),
	)
	.with_directory(accounts.handle())
	.with_api_keys(keyset)
	.with_reputation(pool, 30);
	(dir, state)
}

const ADMIN: &str = "reputation-admin-secret";

/// The server runs one reset at a time, for the whole process: the tests that
/// send one take turns.
static RESETS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(start_paused = true)]
async fn a_reset_stalled_past_its_wait_answers_busy_and_frees_the_slot() {
	let _turn = RESETS.lock().await;
	let (_listener, pool) = silent_database();
	let (_dir, state) = reset_world(pool);
	let app = crate::api::router(state);
	let mut answers = Vec::new();
	for _ in 0..2 {
		let (status, body) = crate::api::tests::base::request_with_body(
			&app,
			"DELETE",
			"/api/v1/antispam/reputation/example.org",
			Some(ADMIN),
			None,
		)
		.await;
		answers.push((status, body.to_string()));
	}
	// The first reset gives up on the stalled database and answers unavailable.
	assert_eq!(
		answers[0].0,
		axum::http::StatusCode::SERVICE_UNAVAILABLE,
		"{}",
		answers[0].1
	);
	// The second reset gets the slot the first one freed: it is not refused as busy with another reset.
	assert!(!answers[1].1.contains("another reset"), "{}", answers[1].1);
}

#[tokio::test(start_paused = true)]
async fn a_reset_with_a_delayed_commit_acknowledgement() {
	let mut outcomes = Vec::new();
	let delayed = std::future::pending::<Result<Option<Removed>, sqlx::Error>>();
	let answer = reset_within(DATABASE_WAIT, delayed, |outcome| {
		outcomes.push(outcome.to_owned());
	})
	.await
	.expect("no database error");
	assert_eq!(answer, None, "the client still reads busy");
	assert_eq!(outcomes, ["unknown"], "the outcome is logged as not known");
}

#[tokio::test(start_paused = true)]
async fn a_reset_answered_in_time_logs_only_a_removal() {
	for (tallies, markers, logged) in [(1, 0, true), (0, 2, true), (0, 0, false)] {
		let removed = Removed { tallies, markers };
		let mut outcomes = Vec::new();
		let answer = reset_within(DATABASE_WAIT, async { Ok(Some(removed)) }, |outcome| {
			outcomes.push(outcome.to_owned());
		})
		.await
		.expect("no database error");
		assert_eq!(answer, Some(Some(removed)));
		let expected: &[&str] = if logged { &["removed"] } else { &[] };
		assert_eq!(outcomes, expected, "{removed:?}");
	}
}

#[tokio::test]
async fn a_list_page_outside_its_range_is_refused() {
	let (_listener, pool) = silent_database();
	let (_dir, state) = reset_world(pool);
	let app = crate::api::router(state);
	for query in ["limit=0", "limit=501", "offset=-1"] {
		let (status, body) = crate::api::tests::base::request_with_body(
			&app,
			"GET",
			&format!("/api/v1/antispam/reputation?{query}"),
			Some(ADMIN),
			None,
		)
		.await;
		assert_eq!(
			status,
			axum::http::StatusCode::BAD_REQUEST,
			"{query}: {body}"
		);
	}
}

#[tokio::test]
async fn reset_audit_timeout_keeps_one_writer() {
	static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
	let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
	let counted = writes.clone();
	let (release, released) = std::sync::mpsc::channel::<()>();
	let slot = take_slot(&SLOT).expect("the slot");
	let answer = write_within(std::time::Duration::from_millis(50), slot, move || {
		counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		let _ = released.recv();
	})
	.await;
	assert!(answer.is_err(), "the wait for the writer is bounded");
	assert!(take_slot(&SLOT).is_err(), "the writer keeps the slot");
	release.send(()).expect("let the writer end");
	let free = tokio::time::timeout(std::time::Duration::from_secs(5), SLOT.acquire()).await;
	assert!(free.is_ok(), "the slot is free once the writer ends");
	assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A database that takes a connection and greets it only when told to, then
/// answers every statement: a request stays in its first database wait for as
/// long as the test wants.
struct HeldDatabase {
	pool: sqlx::PgPool,
	/// Told when a request has reached the database.
	arrived: tokio::sync::oneshot::Receiver<()>,
	/// Lets the database answer.
	answer: std::sync::mpsc::Sender<()>,
	/// The SQL the database was sent.
	statements: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

/// With `tally`, a read finds one tally; without it, none.
fn held_database(tally: bool) -> HeldDatabase {
	let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
	let port = listener.local_addr().expect("address").port();
	let (arrive, arrived) = tokio::sync::oneshot::channel();
	let (answer, answered) = std::sync::mpsc::channel::<()>();
	let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = statements.clone();
	std::thread::spawn(move || {
		let (client, _) = listener.accept().expect("a connection");
		let _ = serve(client, tally, &seen, || {
			arrive.send(()).expect("say a request arrived");
			answered.recv().expect("be told to answer");
		});
	});
	let url = format!("postgres://reset:reset@127.0.0.1:{port}/none?sslmode=disable");
	HeldDatabase {
		pool: sqlx::PgPool::connect_lazy(&url).expect("lazy pool"),
		arrived,
		answer,
		statements,
	}
}

/// One backend message: its tag, its length and its body.
fn message(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
	out.push(tag);
	out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
	out.extend_from_slice(body);
}

/// The zero-terminated string at the front of `body`, which moves past it.
fn text(body: &mut &[u8]) -> String {
	let end = body
		.iter()
		.position(|byte| *byte == 0)
		.expect("a terminator");
	let value = String::from_utf8_lossy(&body[..end]).into_owned();
	*body = &body[end + 1..];
	value
}

/// The columns of a tally, or no columns for a statement that reads none.
fn columns(out: &mut Vec<u8>, sql: &str) {
	if !sql.starts_with("SELECT scope") {
		return message(out, b'n', &[]);
	}
	// text, text, int8, int8, float8, int8.
	let types: [u32; 6] = [25, 25, 20, 20, 701, 20];
	let mut body = (types.len() as u16).to_be_bytes().to_vec();
	for oid in types {
		body.extend_from_slice(b"c\0");
		body.extend_from_slice(&[0; 6]);
		body.extend_from_slice(&oid.to_be_bytes());
		body.extend_from_slice(&[0xff; 6]);
		body.extend_from_slice(&[0; 2]);
	}
	message(out, b'T', &body);
}

/// The one tally of `example.org`, in the binary format.
fn tally_row(out: &mut Vec<u8>) {
	let values: [&[u8]; 6] = [
		b"domain",
		b"example.org",
		&4i64.to_be_bytes(),
		&2i64.to_be_bytes(),
		&0f64.to_be_bytes(),
		&0i64.to_be_bytes(),
	];
	let mut body = (values.len() as u16).to_be_bytes().to_vec();
	for value in values {
		body.extend_from_slice(&(value.len() as u32).to_be_bytes());
		body.extend_from_slice(value);
	}
	message(out, b'D', &body);
}

fn serve(
	mut client: std::net::TcpStream,
	tally: bool,
	seen: &std::sync::Mutex<Vec<String>>,
	hold: impl FnOnce(),
) -> std::io::Result<()> {
	use std::collections::HashMap;
	use std::io::{Read, Write};

	/// The body of a message whose length, read last, counts itself.
	fn body(client: &mut std::net::TcpStream) -> std::io::Result<Vec<u8>> {
		let mut length = [0u8; 4];
		client.read_exact(&mut length)?;
		let mut body = vec![0u8; u32::from_be_bytes(length) as usize - 4];
		client.read_exact(&mut body)?;
		Ok(body)
	}

	body(&mut client)?;
	hold();
	// AuthenticationOk, then ReadyForQuery outside a transaction.
	client.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")?;
	let mut statements: HashMap<String, (String, Vec<u8>)> = HashMap::new();
	let mut bound = String::new();
	let mut status = b'I';
	loop {
		let mut tag = [0u8; 1];
		client.read_exact(&mut tag)?;
		let received = body(&mut client)?;
		let mut rest = received.as_slice();
		let mut out = Vec::new();
		match tag[0] {
			b'Q' => {
				let sql = text(&mut rest);
				seen.lock().expect("statements").push(sql.clone());
				status = if sql.starts_with("BEGIN") { b'T' } else { b'I' };
				let done = format!("{}\0", sql.split(' ').next().unwrap_or_default());
				message(&mut out, b'C', done.as_bytes());
				message(&mut out, b'Z', &[status]);
			}
			b'P' => {
				let name = text(&mut rest);
				let sql = text(&mut rest);
				seen.lock().expect("statements").push(sql.clone());
				// The count and the types of the parameters, as declared.
				statements.insert(name, (sql, rest.to_vec()));
				message(&mut out, b'1', &[]);
			}
			b'D' if rest.first() == Some(&b'S') => {
				rest = &rest[1..];
				let (sql, parameters) = &statements[&text(&mut rest)];
				message(&mut out, b't', parameters);
				columns(&mut out, sql);
			}
			b'D' => columns(&mut out, &bound),
			b'B' => {
				text(&mut rest);
				bound = statements[&text(&mut rest)].0.clone();
				message(&mut out, b'2', &[]);
			}
			b'E' => {
				let done: &[u8] = if bound.starts_with("SELECT scope") {
					if tally {
						tally_row(&mut out);
						b"SELECT 1\0"
					} else {
						b"SELECT 0\0"
					}
				} else if bound.starts_with("DELETE") {
					b"DELETE 1\0"
				} else {
					b"SET\0"
				};
				message(&mut out, b'C', done);
			}
			b'S' => message(&mut out, b'Z', &[status]),
			b'C' => message(&mut out, b'3', &[]),
			b'X' => return Ok(()),
			_ => {}
		}
		client.write_all(&out)?;
	}
}

/// Sends `method path` with the admin key and, while the request waits for the
/// database, confines the key to a domain.
async fn narrowed_during_the_database_wait(
	method: &str,
	path: &str,
	tally: bool,
) -> (axum::http::StatusCode, String, Vec<String>) {
	let database = held_database(tally);
	let (_dir, state) = reset_world(database.pool);
	let app = crate::api::router(state.clone());
	let narrowed = format!(
		"[[keys]]\nlabel = \"admin\"\nhash = \"{}\"\n\
		 scopes = [\"read\", \"write\"]\ndomains = [\"example.org\"]\n",
		crate::api::api_keys::sha256_hash(ADMIN)
	);
	let request = crate::api::tests::base::request_with_body(&app, method, path, Some(ADMIN), None);
	let narrow = async {
		database.arrived.await.expect("the request waits");
		state.api_keys().reload_from(&narrowed).expect("reload");
		database.answer.send(()).expect("answer");
	};
	let ((status, body), ()) = tokio::join!(request, narrow);
	let statements = database.statements.lock().expect("statements").clone();
	(status, body.to_string(), statements)
}

#[tokio::test]
async fn list_rechecks_authorization_after_pool_wait() {
	let (status, body, _) =
		narrowed_during_the_database_wait("GET", "/api/v1/antispam/reputation", true).await;
	assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
	assert!(!body.contains("example.org"), "{body}");
}

#[tokio::test]
async fn show_rechecks_authorization_after_pool_wait() {
	for tally in [true, false] {
		let (status, body, _) = narrowed_during_the_database_wait(
			"GET",
			"/api/v1/antispam/reputation/example.org",
			tally,
		)
		.await;
		assert_eq!(
			status,
			axum::http::StatusCode::FORBIDDEN,
			"tally {tally}: {body}"
		);
	}
}

#[tokio::test]
async fn reset_rechecks_authorization_after_pool_wait() {
	let _turn = RESETS.lock().await;
	let (status, body, statements) = narrowed_during_the_database_wait(
		"DELETE",
		"/api/v1/antispam/reputation/example.org",
		true,
	)
	.await;
	assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
	assert!(
		!statements
			.iter()
			.any(|sql| sql.starts_with("DELETE") || sql.starts_with("COMMIT")),
		"nothing is deleted: {statements:?}"
	);
	assert!(take_reset_slot().is_ok(), "the slot is free again");
}

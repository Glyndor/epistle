//! A credential withdrawal holds for every sign-in that starts after it returns.
//!
//! Invariant: once an API key is revoked, an app password is removed or the
//! `protocols` of an account are narrowed, no sign-in on IMAP, POP3, submission
//! or the API that starts after the change returned succeeds, including a
//! sign-in on a connection that was opened before the change. A sign-in that
//! started before the change either succeeds whole (the success reply, and the
//! session answers a command) or fails whole (exactly its protocol's refusal).
//! The sequential part uses connections opened before the three changes and
//! fresh connections after each one. The racing part starts sign-ins on every
//! front from one barrier together with the changes, and judges each sign-in
//! against every change that had returned when it was sent. The counter of
//! returned changes is advanced just after each change returns, so a sign-in
//! sent in that gap is not judged: the racing checks are a lower bound.
//!
//! A sign-in answered with the withdrawal reply, or a signed-in session ended
//! by it, is right only when a change that withdraws that access had begun
//! before the answer was read; the counter of begun changes is set before each
//! change starts, because a change can end a session before it returns. Any
//! other answer is a failure, and a withdrawal answer is never an admission.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use epistle::api::ApiKeyStore;
use epistle::config::Protocol;
use tokio::sync::Barrier;

use super::revocation_wire::{
	ACCOUNT, Answer, Fixture, Front, IMAP_OK, IMAP_WITHDRAWN, KEY_LABEL, POP3_WITHDRAWN, SMTP_OK,
	SMTP_WITHDRAWN, answer_after_sign_in, api_answer, api_call, app_secret, imap_login,
	imap_upgraded, key_secret, login_answer, pop3_connect, pop3_login, submission_login,
};
use super::support::{SEED, seed};
use super::wire;

/// Sign-ins per front in the racing part: one with the password, one with the
/// app password.
const ROUNDS: usize = 2;

/// The three changes, in the order the racing part makes them.
const CHANGES: [&str; 3] = [
	"app password removed",
	"API key revoked",
	"protocols narrowed",
];

const FRONTS: [Front; 4] = [Front::Imap, Front::Pop3, Front::Submission, Front::Api];

/// Whether change `index` of [`CHANGES`] withdraws a sign-in made on `front`,
/// with an app password when `app_password` is set. Narrowing the protocols
/// withdraws every sign-in of the test.
fn withdraws(index: usize, front: Front, app_password: bool) -> bool {
	match index {
		0 => app_password,
		1 => matches!(front, Front::Api),
		_ => true,
	}
}

/// Whether one of the first `began` changes withdraws this access.
fn withdrawal_begun(front: Front, app_password: bool, began: usize) -> bool {
	(0..began).any(|index| withdraws(index, front, app_password))
}

/// How far the changes have got: `began` is set before each change starts and
/// `returned` just after it returns.
#[derive(Default)]
struct Progress {
	began: AtomicUsize,
	returned: AtomicUsize,
}

struct Attempt {
	front: Front,
	app_password: bool,
	/// How many of the changes had returned when this sign-in was sent.
	changes: usize,
	answer: Answer,
	/// How many of the changes had begun when the sign-in's answer was read.
	began: usize,
	/// Whether an admitted session was ended by the withdrawal reply.
	ended: bool,
	/// How many of the changes had begun when the withdrawal reply was read.
	ended_began: usize,
}

/// Remove every app password of the account, on disk and in the running directory.
fn withdraw_app_passwords(fixture: &Fixture) {
	fixture
		.store
		.remove_all_app_passwords(ACCOUNT)
		.expect("app passwords removed");
}

/// Revoke the account's API key, then reload the key set the API reads.
fn revoke_key(fixture: &Fixture) {
	let mut keys = ApiKeyStore::open(fixture.root.path()).expect("key store");
	keys.remove(KEY_LABEL).expect("key revoked");
	fixture
		.keys
		.reload_file(&fixture.root.path().join("api_keys.toml"))
		.expect("key set reloaded");
}

/// Narrow the account to a protocol that none of the four fronts uses.
fn narrow_protocols(fixture: &Fixture) {
	fixture
		.store
		.set_allowed_protocols(ACCOUNT, Some(vec![Protocol::Smtp]))
		.expect("protocols narrowed");
}

/// Before any change each front admits each credential, so a refusal later
/// means the change and not a broken front.
async fn control(fixture: &Fixture, password: &str) {
	let mut imap = imap_upgraded(fixture.imap, &fixture.mail.connector).await;
	assert_eq!(
		imap_login(&mut imap, password).await,
		IMAP_OK,
		"control: IMAP"
	);
	let mut pop3 = pop3_connect(fixture.pop3, &fixture.mail.connector).await;
	assert!(
		pop3_login(&mut pop3, password).await.starts_with("+OK"),
		"control: POP3"
	);
	let mut submission = fixture.tls.connect(&fixture.smtp).await;
	assert_eq!(
		submission_login(&mut submission, password).await,
		SMTP_OK,
		"control: submission"
	);
}

/// Record a sign-in that started after its change returned. A refusal is
/// whole, and so is a withdrawal: the change returned before the sign-in was
/// sent, so it had begun. Any other answer is a failure.
fn judge(violations: &mut Vec<String>, change: &str, front: Front, answer: Answer) {
	match answer {
		Answer::Admitted => violations.push(format!(
			"{change}: {} sign-in admitted after the change returned",
			front.name()
		)),
		Answer::Refused | Answer::Withdrawn => {}
		Answer::Broken => violations.push(format!(
			"{change}: {} sign-in answer is neither whole success nor whole refusal",
			front.name()
		)),
	}
}

/// Sign in on new IMAP, POP3 and submission connections, judging each reply as
/// a sign-in that started after `change` returned.
async fn fresh_sign_ins(
	fixture: &Fixture,
	change: &str,
	password: &str,
	violations: &mut Vec<String>,
) {
	let mut imap = imap_upgraded(fixture.imap, &fixture.mail.connector).await;
	let reply = imap_login(&mut imap, password).await;
	judge(
		violations,
		change,
		Front::Imap,
		login_answer(Front::Imap, &reply),
	);
	let mut pop3 = pop3_connect(fixture.pop3, &fixture.mail.connector).await;
	let reply = pop3_login(&mut pop3, password).await;
	judge(
		violations,
		change,
		Front::Pop3,
		login_answer(Front::Pop3, &reply),
	);
	let mut submission = fixture.tls.connect(&fixture.smtp).await;
	let reply = submission_login(&mut submission, password).await;
	judge(
		violations,
		change,
		Front::Submission,
		login_answer(Front::Submission, &reply),
	);
}

/// Connections opened before each change, signed in on after it, and fresh
/// connections signed in on after each change.
async fn sessions_opened_before_the_changes() -> Vec<String> {
	let fixture = Fixture::start().await;
	for password in [&*wire::PASSWORD, app_secret()] {
		control(&fixture, password).await;
	}
	let (status, body) = api_call(&fixture.api, key_secret()).await;
	assert!(
		api_answer(status, &body) == Answer::Admitted,
		"control: API"
	);

	let mut imap_app = imap_upgraded(fixture.imap, &fixture.mail.connector).await;
	let mut pop3_app = pop3_connect(fixture.pop3, &fixture.mail.connector).await;
	let mut submission_app = fixture.tls.connect(&fixture.smtp).await;
	let mut imap_primary = imap_upgraded(fixture.imap, &fixture.mail.connector).await;
	let mut pop3_primary = pop3_connect(fixture.pop3, &fixture.mail.connector).await;
	let mut submission_primary = fixture.tls.connect(&fixture.smtp).await;

	let mut violations = Vec::new();
	withdraw_app_passwords(&fixture);
	fresh_sign_ins(
		&fixture,
		"app password removed",
		app_secret(),
		&mut violations,
	)
	.await;
	let reply = imap_login(&mut imap_app, app_secret()).await;
	judge(
		&mut violations,
		"app password removed",
		Front::Imap,
		login_answer(Front::Imap, &reply),
	);
	let reply = pop3_login(&mut pop3_app, app_secret()).await;
	judge(
		&mut violations,
		"app password removed",
		Front::Pop3,
		login_answer(Front::Pop3, &reply),
	);
	let reply = submission_login(&mut submission_app, app_secret()).await;
	judge(
		&mut violations,
		"app password removed",
		Front::Submission,
		login_answer(Front::Submission, &reply),
	);

	revoke_key(&fixture);
	let (status, body) = api_call(&fixture.api, key_secret()).await;
	judge(
		&mut violations,
		"API key revoked",
		Front::Api,
		api_answer(status, &body),
	);

	narrow_protocols(&fixture);
	let password = &*wire::PASSWORD;
	fresh_sign_ins(&fixture, "protocols narrowed", password, &mut violations).await;
	let reply = imap_login(&mut imap_primary, password).await;
	judge(
		&mut violations,
		"protocols narrowed",
		Front::Imap,
		login_answer(Front::Imap, &reply),
	);
	let reply = pop3_login(&mut pop3_primary, password).await;
	judge(
		&mut violations,
		"protocols narrowed",
		Front::Pop3,
		login_answer(Front::Pop3, &reply),
	);
	let reply = submission_login(&mut submission_primary, password).await;
	judge(
		&mut violations,
		"protocols narrowed",
		Front::Submission,
		login_answer(Front::Submission, &reply),
	);
	violations
}

/// One sign-in on `front`. The counter of returned changes is read just before
/// the sign-in is sent; the counter of begun changes is read as soon as the
/// sign-in's answer, and then the withdrawal reply, have been read.
async fn attempt(
	fixture: &Fixture,
	front: Front,
	password: &str,
	app_password: bool,
	progress: &Progress,
) -> Attempt {
	let (changes, answer, began, ended, ended_began) = match front {
		Front::Imap => {
			let mut stream = imap_upgraded(fixture.imap, &fixture.mail.connector).await;
			let changes = progress.returned.load(Ordering::SeqCst);
			let answer = login_answer(front, &imap_login(&mut stream, password).await);
			let began = progress.began.load(Ordering::SeqCst);
			let mut ended = false;
			let mut ended_began = 0;
			if answer == Answer::Admitted {
				ended = answer_after_sign_in(
					&mut stream,
					b"N NOOP\r\n",
					"N OK NOOP completed\r\n",
					IMAP_WITHDRAWN,
				)
				.await;
				ended_began = progress.began.load(Ordering::SeqCst);
			}
			(changes, answer, began, ended, ended_began)
		}
		Front::Pop3 => {
			let mut stream = pop3_connect(fixture.pop3, &fixture.mail.connector).await;
			let changes = progress.returned.load(Ordering::SeqCst);
			let answer = login_answer(front, &pop3_login(&mut stream, password).await);
			let began = progress.began.load(Ordering::SeqCst);
			let mut ended = false;
			let mut ended_began = 0;
			if answer == Answer::Admitted {
				ended =
					answer_after_sign_in(&mut stream, b"QUIT\r\n", "+OK bye\r\n", POP3_WITHDRAWN)
						.await;
				ended_began = progress.began.load(Ordering::SeqCst);
				if !ended {
					wire::closed(&mut stream).await;
				}
			}
			(changes, answer, began, ended, ended_began)
		}
		Front::Submission => {
			let mut stream = fixture.tls.connect(&fixture.smtp).await;
			let changes = progress.returned.load(Ordering::SeqCst);
			let answer = login_answer(front, &submission_login(&mut stream, password).await);
			let began = progress.began.load(Ordering::SeqCst);
			let mut ended = false;
			let mut ended_began = 0;
			if answer == Answer::Admitted {
				ended = answer_after_sign_in(
					&mut stream,
					b"QUIT\r\n",
					"221 2.0.0 closing connection\r\n",
					SMTP_WITHDRAWN,
				)
				.await;
				ended_began = progress.began.load(Ordering::SeqCst);
				if !ended {
					wire::closed(&mut stream).await;
				}
			}
			(changes, answer, began, ended, ended_began)
		}
		Front::Api => {
			let changes = progress.returned.load(Ordering::SeqCst);
			let (status, body) = api_call(&fixture.api, key_secret()).await;
			let answer = api_answer(status, &body);
			let began = progress.began.load(Ordering::SeqCst);
			(changes, answer, began, false, 0)
		}
	};
	Attempt {
		front,
		app_password,
		changes,
		answer,
		began,
		ended,
		ended_began,
	}
}

async fn race(
	fixture: Arc<Fixture>,
	front: Front,
	barrier: Arc<Barrier>,
	progress: Arc<Progress>,
) -> Vec<Attempt> {
	barrier.wait().await;
	let mut attempts = Vec::new();
	for round in 0..ROUNDS {
		let app_password = round % 2 == 1;
		let password = if app_password {
			app_secret()
		} else {
			&*wire::PASSWORD
		};
		// The API takes its key, so an app password is only sent to the mail fronts.
		let app_password = app_password && !matches!(front, Front::Api);
		attempts.push(attempt(&fixture, front, password, app_password, &progress).await);
	}
	attempts
}

/// Sign-ins from every front, started from one barrier together with the changes.
async fn sign_ins_racing_the_changes() -> Vec<String> {
	let fixture = Arc::new(Fixture::start().await);
	let barrier = Arc::new(Barrier::new(FRONTS.len() + 1));
	let progress = Arc::new(Progress::default());
	let mut signers = tokio::task::JoinSet::new();
	for front in FRONTS {
		signers.spawn(race(
			Arc::clone(&fixture),
			front,
			Arc::clone(&barrier),
			Arc::clone(&progress),
		));
	}
	let mutator = {
		let (fixture, barrier, progress) = (
			Arc::clone(&fixture),
			Arc::clone(&barrier),
			Arc::clone(&progress),
		);
		tokio::spawn(async move {
			barrier.wait().await;
			progress.began.store(1, Ordering::SeqCst);
			withdraw_app_passwords(&fixture);
			progress.returned.store(1, Ordering::SeqCst);
			progress.began.store(2, Ordering::SeqCst);
			revoke_key(&fixture);
			progress.returned.store(2, Ordering::SeqCst);
			progress.began.store(3, Ordering::SeqCst);
			narrow_protocols(&fixture);
			progress.returned.store(3, Ordering::SeqCst);
		})
	};
	let mut attempts = Vec::new();
	while let Some(done) = signers.join_next().await {
		attempts.extend(done.expect("sign-in task"));
	}
	mutator.await.expect("change task");
	let mut violations = Vec::new();
	for attempt in &attempts {
		let name = attempt.front.name();
		match attempt.answer {
			Answer::Admitted => {
				let returned = (0..attempt.changes)
					.find(|&index| withdraws(index, attempt.front, attempt.app_password));
				if let Some(index) = returned {
					violations.push(format!(
						"{}: {name} sign-in begun after the change returned was admitted",
						CHANGES[index]
					));
				}
			}
			Answer::Refused => {}
			Answer::Withdrawn => {
				if !withdrawal_begun(attempt.front, attempt.app_password, attempt.began) {
					violations.push(format!(
						"{name} sign-in answered with a withdrawal although no change withdrawing it had begun"
					));
				}
			}
			Answer::Broken => violations.push(format!(
				"{name} sign-in answer is neither whole success nor whole refusal"
			)),
		}
		if attempt.ended
			&& !withdrawal_begun(attempt.front, attempt.app_password, attempt.ended_began)
		{
			violations.push(format!(
				"{name} session ended by a withdrawal although no change withdrawing it had begun"
			));
		}
	}
	violations
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_holds_for_every_sign_in_that_starts_after_it_returns() {
	seed("revocation");
	let mut violations = sessions_opened_before_the_changes().await;
	violations.extend(sign_ins_racing_the_changes().await);
	assert!(
		violations.is_empty(),
		"seed={SEED:#x} sign-in admitted after a withdrawal: {violations:?}"
	);
}

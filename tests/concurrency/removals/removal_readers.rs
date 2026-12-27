//! An account removed while its IMAP sessions read it and while deliveries to
//! it are finalised.
//!
//! Invariant: once the removal returns, a read on a session signed in as the
//! removed account gets the withdrawal notice and no mail. A read that began
//! before the removal returned either completes whole or gets the notice. An
//! account that takes the name afterwards sees none of the removed mailbox, and
//! a session signed in before the removal gets the notice for its next command
//! instead of acting for the new account. Every final dot of a delivery is
//! answered, and a dot sent after the removal returned is never accepted with a
//! 250. The removal and the readers and dots start from one barrier in the
//! racing rounds, and after the removal in the others. The change flag is set
//! just after the removal returns, so a read or a dot sent in that gap is not
//! judged: the checks cover the commands sent once the flag is set.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use epistle::directory_store::{AccountStore, QueuePolicy, remove_account};
use epistle::smtp::server::Server;
use epistle::storage::{FsSpool, LocalDelivery};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use super::super::revocation_wire::{
	ACCOUNT, IMAP_OK, MailTls, imap_login, imap_noop, imap_upgraded,
};
use super::super::support::{Listener, SEED, TlsStream, data, message, seed};
use super::super::wire;
use super::removal::{account_store, add_tester, finish, leftovers, sessions_before_the_dot};

/// IMAP sessions that read the account across the removal.
const READERS: usize = 4;
const LINES: usize = 8;
/// The id of the one delivery made before the removal, so the mailbox exists.
const CONTROL_ID: usize = 9999;
/// What a session signed in as a withdrawn account gets for its next command.
const WITHDRAWN: &str = "* BYE account no longer available\r\n";

/// What one read on an IMAP session saw.
struct Seen {
	/// Whether the removal had returned when the read was sent.
	before: bool,
	withdrawn: bool,
	ok: bool,
}

/// Select the INBOX and return every reply up to the tagged one.
async fn select(stream: &mut TlsStream) -> Vec<String> {
	wire::send(stream, b"S SELECT INBOX\r\n").await;
	let mut lines = Vec::new();
	loop {
		let line = wire::line(stream)
			.await
			.expect("SELECT reply")
			.expect("SELECT open");
		let tagged = line.starts_with("S ");
		lines.push(line);
		if tagged {
			return lines;
		}
	}
}

/// One FETCH on a session signed in before the removal. The change flag is read
/// just before the command is sent.
async fn read(mut stream: TlsStream, changed: Arc<AtomicBool>) -> Seen {
	let before = changed.load(Ordering::SeqCst);
	wire::send(&mut stream, b"F FETCH 1 (UID)\r\n").await;
	let mut lines = Vec::new();
	loop {
		let line = wire::line(&mut stream)
			.await
			.expect("FETCH reply")
			.expect("FETCH open");
		let end = line.starts_with("F ") || line == WITHDRAWN;
		lines.push(line);
		if end {
			break;
		}
	}
	Seen {
		before,
		withdrawn: lines.len() == 1 && lines[0] == WITHDRAWN,
		ok: lines.last().is_some_and(|line| line.starts_with("F OK ")),
	}
}

/// The final dot of one delivery, with the change flag read just before the dot
/// is sent. The flag tells whether the removal had returned when it was sent.
async fn dot(mut stream: TcpStream, changed: Arc<AtomicBool>) -> (bool, String) {
	let after_removal = changed.load(Ordering::SeqCst);
	(after_removal, finish(&mut stream).await)
}

async fn remove(store: &AccountStore, spool: &FsSpool, data_dir: &Path) {
	remove_account(store, spool, data_dir, ACCOUNT, QueuePolicy::Drain, None)
		.await
		.expect("removal returns");
}

/// An IMAP listener over the store and the mailbox root, and the guard that
/// stops it when dropped.
async fn start_imap(
	root: &Path,
	store: &AccountStore,
	mail: &MailTls,
) -> (SocketAddr, wire::AbortOnDrop) {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind IMAP");
	let addr = listener.local_addr().expect("IMAP address");
	let server = epistle::imap::server::Server::new(
		"mail.epistle.test",
		root.to_path_buf(),
		store.handle(),
		mail.acceptor.clone(),
		epistle::imap::server::TlsMode::StartTls,
	);
	let task = tokio::spawn(Arc::new(server).serve(listener));
	(addr, wire::AbortOnDrop(task.abort_handle()))
}

/// One round. `after_removal` starts every read and every dot once the removal
/// has returned; otherwise they and the removal start from one barrier.
async fn round(after_removal: bool) -> Vec<String> {
	let root = tempfile::tempdir().expect("data dir");
	let store = account_store(root.path());
	let spool = FsSpool::open(root.path()).expect("spool");
	let sink = Arc::new(LocalDelivery::new(root.path(), store.handle()).expect("local delivery"));
	let listener =
		Listener::start(Server::new("mx.epistle.test", sink).with_directory(store.handle())).await;
	let mut control = listener.connect().await;
	data(&mut control, false).await;
	wire::send(&mut control, &message(CONTROL_ID, LINES, false)).await;
	assert_eq!(finish(&mut control).await, wire::OK);
	wire::quit(&mut control).await;
	assert!(
		!leftovers(root.path()).is_empty(),
		"setup: the mailbox exists before removal"
	);

	let mail = MailTls::new();
	let (imap, _imap) = start_imap(root.path(), &store, &mail).await;

	let mut readers = Vec::new();
	for _ in 0..READERS {
		let mut stream = imap_upgraded(imap, &mail.connector).await;
		assert_eq!(
			imap_login(&mut stream, &wire::PASSWORD).await,
			IMAP_OK,
			"setup: IMAP login"
		);
		let lines = select(&mut stream).await;
		assert!(
			lines.last().is_some_and(|line| line.starts_with("S OK ")),
			"setup: SELECT {lines:?}"
		);
		readers.push(stream);
	}

	let sessions = sessions_before_the_dot(&listener).await;
	let changed = Arc::new(AtomicBool::new(false));
	let mut dots = JoinSet::new();
	let mut reads = JoinSet::new();
	if after_removal {
		remove(&store, &spool, root.path()).await;
		changed.store(true, Ordering::SeqCst);
		for stream in sessions {
			dots.spawn(dot(stream, Arc::clone(&changed)));
		}
		for stream in readers {
			reads.spawn(read(stream, Arc::clone(&changed)));
		}
	} else {
		let barrier = Arc::new(Barrier::new(sessions.len() + READERS + 1));
		for stream in sessions {
			let (barrier, changed) = (Arc::clone(&barrier), Arc::clone(&changed));
			dots.spawn(async move {
				barrier.wait().await;
				dot(stream, changed).await
			});
		}
		for stream in readers {
			let (barrier, changed) = (Arc::clone(&barrier), Arc::clone(&changed));
			reads.spawn(async move {
				barrier.wait().await;
				read(stream, changed).await
			});
		}
		let remover = {
			let (store, spool, path, barrier, changed) = (
				Arc::clone(&store),
				spool,
				root.path().to_path_buf(),
				Arc::clone(&barrier),
				Arc::clone(&changed),
			);
			tokio::spawn(async move {
				barrier.wait().await;
				remove(&store, &spool, &path).await;
				changed.store(true, Ordering::SeqCst);
			})
		};
		remover.await.expect("removal task");
	}

	let mut violations = Vec::new();
	while let Some(done) = dots.join_next().await {
		let (sent_after, reply) = done.expect("delivery task");
		if !matches!(reply.get(..1), Some("2" | "4" | "5")) {
			violations.push(format!("a final dot got no answer: {reply:?}"));
		}
		if sent_after && reply.starts_with("250") {
			violations.push(format!(
				"a dot sent after the removal returned was accepted: {reply:?}"
			));
		}
	}
	while let Some(seen) = reads.join_next().await {
		let seen = seen.expect("read task");
		if seen.before && !seen.withdrawn {
			violations.push("a read sent after the removal returned got mail".to_string());
		}
		if !seen.withdrawn && !seen.ok {
			violations.push("a read ended neither whole nor withdrawn".to_string());
		}
	}
	let left = leftovers(root.path());
	if !left.is_empty() {
		violations.push(format!("the removed account left data behind: {left:?}"));
	}

	// The name taken again: the new account must not see the removed mailbox.
	add_tester(&store);
	let mut stream = imap_upgraded(imap, &mail.connector).await;
	assert_eq!(
		imap_login(&mut stream, &wire::PASSWORD).await,
		IMAP_OK,
		"new account: IMAP login"
	);
	let lines = select(&mut stream).await;
	assert!(
		lines.last().is_some_and(|line| line.starts_with("S OK ")),
		"new account: SELECT {lines:?}"
	);
	if lines
		.iter()
		.any(|line| line.ends_with(" EXISTS\r\n") && !line.starts_with("* 0 "))
	{
		violations.push(format!(
			"the account that took the name sees old mail: {lines:?}"
		));
	}
	violations
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_account_removed_under_imap_reads_and_deliveries_is_gone_for_all_of_them() {
	seed("account removal readers");
	for after_removal in [true, false, false] {
		let violations = round(after_removal).await;
		assert!(
			violations.is_empty(),
			"seed={SEED:#x} after_removal={after_removal}: {violations:?}"
		);
	}
}

/// A session signed in before the removal keeps the identity it signed in with,
/// so the account that takes the name does not act for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_signed_in_before_the_removal_does_not_act_for_the_name_taken_again() {
	seed("account removal name reuse");
	let root = tempfile::tempdir().expect("data dir");
	let store = account_store(root.path());
	let spool = FsSpool::open(root.path()).expect("spool");
	let mail = MailTls::new();
	let (imap, _imap) = start_imap(root.path(), &store, &mail).await;
	let mut session = imap_upgraded(imap, &mail.connector).await;
	assert_eq!(
		imap_login(&mut session, &wire::PASSWORD).await,
		IMAP_OK,
		"setup: IMAP login"
	);
	imap_noop(&mut session).await;

	remove(&store, &spool, root.path()).await;
	add_tester(&store);
	wire::send(&mut session, b"N NOOP\r\n").await;
	let reply = wire::line(&mut session)
		.await
		.expect("NOOP reply")
		.expect("connection open");
	assert_eq!(
		reply, WITHDRAWN,
		"a session of the removed account acted for the account that took the name"
	);
	wire::closed(&mut session).await;
}

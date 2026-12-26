//! A held submission whose release is killed with `SIGKILL` at each storage
//! step of the undo records, then released again by a real child restart.
//!
//! The cut points are the storage calls of the release. Into the spool sink
//! they are all of them: the claim, the staging of the queue entry, the move of
//! the claim to `handed/`, the publication of the entry, the records and the
//! directory syncs that follow each. Into the routing sink they are the undo
//! storage calls only: the mailbox write is not a cut point here (the generic
//! `SIGKILL` cases in `crash.rs` cover it), and the move to `handed/` is the
//! cut right after it.
//!
//! Invariants, checked at every cut:
//! - Spool sink: after the restart the spool holds one entry for the
//!   submission when the cancel the parent sends after the kill lost, and none
//!   when it won.
//! - Routing sink with a local recipient: the same holds for the recipient's
//!   mailbox copies, and no outbound entry is written.
//! - A restart after the entry was published keeps the recipient state that the
//!   queue recorded in the envelope.
//!
//! In every case the account keeps no pending or claimed record afterwards.
//! The cancel is judged at a time before the release, so it wins exactly when
//! the killed pass had not yet moved the submission out of `pending/`, and it
//! is refused once the claim has moved it.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, mpsc};

use epistle::directory_store::AccountId;
use epistle::smtp::session::AcceptedMessage;
use epistle::smtp::sink::{MessageSink, Submission};
use epistle::storage::delivery_log::now_epoch;
use epistle::storage::undo::{CancelError, Canceller, Held, NoticeStyle, Releaser, UndoStore};
use epistle::storage::{FsSpool, MessageCrypto, RecipientState, RecipientStatus, SplitDelivery};
use uuid::Uuid;

use super::{crash_trace, support::*};

const LINES: usize = 64;
/// The epoch second from which the submission is due.
const RELEASE_AT: u64 = 1;
const ID: Uuid = Uuid::from_u128(0x1426_cc01_0000_0000_0000_0000_0000_0001);

struct Process(Child);

impl Drop for Process {
	fn drop(&mut self) {
		let _ = self.0.kill();
		let _ = self.0.wait();
	}
}

/// Start the test executable as a releasing child that releases into the sink
/// named `sink`. It returns the child, the pipe that lets its pass run, and the
/// runtime thread the tracer follows.
fn spawn(root: &Path, sink: &str) -> (Process, ChildStdin, i32) {
	let mut child = Command::new(std::env::current_exe().expect("test executable"))
		.args([
			"--exact",
			"undo_release::child_release",
			"--ignored",
			"--nocapture",
			"--test-threads=1",
		])
		.env("EPISTLE_CC_CHILD_ROOT", root)
		.env("EPISTLE_CC_CHILD_SINK", sink)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::inherit())
		.spawn()
		.expect("start real child process");
	let stdin = child.stdin.take().expect("child stdin");
	let output = child.stdout.take().expect("child stdout");
	let (tx, rx) = mpsc::sync_channel(1);
	std::thread::spawn(move || {
		// Output is drained to its end, so the child never writes to a closed pipe.
		let mut tx = Some(tx);
		for line in BufReader::new(output).lines().map_while(Result::ok) {
			if let Some((_, tid)) = line.split_once("CC_READY ")
				&& let Some(ready) = tx.take()
			{
				let _ = ready.send(tid.trim().to_string());
			}
		}
	});
	let tid = rx.recv_timeout(DEADLINE).expect("child readiness deadline");
	(Process(child), stdin, tid.parse().expect("child tid"))
}

/// Let the child run its pass: the pass starts on the first line of its stdin.
fn start(mut stdin: ChildStdin) {
	let _ = stdin.write_all(b"go\n");
}

/// Run only when the parent selects it with a private store path and a sink
/// name. It runs one release pass once the parent says so, so the parent can
/// arm the tracer first.
#[test]
#[ignore = "subprocess entry point"]
fn child_release() {
	let Some(root) = std::env::var_os("EPISTLE_CC_CHILD_ROOT") else {
		return;
	};
	let root = PathBuf::from(root);
	let sink = std::env::var("EPISTLE_CC_CHILD_SINK").expect("child sink");
	let store =
		Arc::new(UndoStore::open(&root, MessageCrypto::disabled()).expect("reopen undo store"));
	let inner: Arc<dyn MessageSink> = match sink.as_str() {
		"spool" => {
			Arc::new(FsSpool::open_audited(&root, MessageCrypto::disabled()).expect("reopen spool"))
		}
		// The production routing sink: a local recipient is written to its mailbox.
		"routing" => Arc::new(SplitDelivery::new(&root, directory()).expect("reopen routing sink")),
		_ => panic!("unknown child sink"),
	};
	// `Releaser::new` puts back what an earlier pass, killed in the middle, had claimed.
	let releaser = Releaser::new(
		store,
		inner,
		NoticeStyle {
			hostname: "mx.epistle.test".into(),
			auto_submitted: true,
			auto_response_suppress: true,
		},
	);
	// SAFETY: gettid has no arguments and only identifies this thread, which runs the pass.
	let tid = unsafe { libc::syscall(libc::SYS_gettid) };
	println!("CC_READY {tid}");
	std::io::stdout().flush().expect("flush readiness");
	let mut line = String::new();
	std::io::stdin()
		.read_line(&mut line)
		.expect("start line from the parent");
	releaser.release_due(now_epoch()).expect("release pass");
}

/// The submission the parent holds before the release. It was made by the
/// account `account_id` names, or by an account with no identifier.
fn held(account_id: Option<AccountId>) -> Held {
	Held {
		id: ID,
		account: "tester".into(),
		account_id,
		accepted_at: 0,
		release_at: RELEASE_AT,
		message: AcceptedMessage {
			reverse_path: "sender@remote.test".into(),
			recipients: vec!["tester@epistle.test".into()],
			data: message(1, LINES, false),
			require_tls: false,
			mailbox: None,
			tlsrpt_verified: false,
			sender_verified: false,
			no_dsn: Vec::new(),
		},
		submission: Submission::default(),
		served: Vec::new(),
		attempts: 0,
	}
}

/// The cut points of one release into the spool sink: the claim (3), the
/// staging of the entry (5), the move to `handed/` (4), the publication (4) and
/// the records with their last sync (5, or 9 with the identifier).
const fn spool_cuts(owned: bool) -> usize {
	if owned { 25 } else { 21 }
}

/// The cut points into the routing sink with a local recipient, which stages
/// and publishes nothing: the claim (3), the move to `handed/` (4) and the
/// records with their last sync (5, or 9 with the identifier).
const fn routing_cuts(owned: bool) -> usize {
	if owned { 16 } else { 12 }
}

/// The first cut at which the spool entry is published.
const PUBLISHED_FROM: usize = 15;

/// Start the pass of the child `killed` and kill it at storage step `cut`
/// below `temporary`.
/// Returns the call the tracer stopped at; `case` names the scenario in
/// failure messages.
fn kill_release(
	killed: &mut Process,
	stdin: ChildStdin,
	tid: i32,
	temporary: PathBuf,
	cut: usize,
	case: &str,
) -> String {
	let pid = killed.0.id() as i32;
	let (ready_tx, ready_rx) = mpsc::sync_channel(1);
	let tracer =
		std::thread::spawn(move || crash_trace::kill_at(pid, tid, temporary, cut, ready_tx));
	ready_rx
		.recv_timeout(DEADLINE)
		.expect("ptrace readiness; Linux ptrace permission required");
	start(stdin);
	let point = tracer
		.join()
		.expect("tracer thread")
		.expect("reach storage cut and SIGKILL");
	let status = killed.0.wait().expect("reap killed child");
	assert_eq!(
		status.signal(),
		Some(libc::SIGKILL),
		"seed={SEED:#x} {case} the release was not killed"
	);
	point
}

/// The copies `sink` delivered: the spool entries of the spool sink, each of
/// which must load whole, and the mailbox copies of the routing sink, which
/// writes no outbound entry for a local recipient.
fn delivered_copies(root: &Path, sink: &str) -> BTreeMap<usize, usize> {
	let spool = FsSpool::open_audited(root, MessageCrypto::disabled()).expect("reopen spool");
	if sink == "routing" {
		assert!(
			spool.list().expect("list queue").is_empty(),
			"a local recipient left an outbound entry"
		);
		return inventory(mailbox_copies(root), LINES, false);
	}
	let delivered: Vec<Vec<u8>> = spool
		.list()
		.expect("list queue")
		.into_iter()
		.map(|id| {
			let entry = spool
				.load(id)
				.expect("published envelope has complete body");
			assert_eq!(
				entry.envelope.id, id,
				"envelope identity matches its queue entry"
			);
			assert_eq!(entry.envelope.reverse_path, "sender@remote.test");
			assert_eq!(entry.envelope.recipients, ["tester@epistle.test"]);
			entry.data
		})
		.collect();
	inventory(delivered, LINES, false)
}

/// The mailbox copies of the test account; there are none before a delivery.
fn mailbox_copies(root: &Path) -> Vec<Vec<u8>> {
	if root.join("accounts/tester/new").is_dir() {
		mailbox(root)
	} else {
		Vec::new()
	}
}

/// Kill the release at storage step `cut` into `sink`, cancel after the kill,
/// restart the release in a new child, and check what `sink` delivered.
fn kill_then_restart(sink: &str, owned: bool, cut: usize) {
	let case = format!("sink={sink} owned={owned} cut={cut}");
	eprintln!("seed={SEED:#x} {case}");
	let root = tempfile::tempdir().expect("undo store");
	let account_id = owned.then(AccountId::new);
	UndoStore::open(root.path(), MessageCrypto::disabled())
		.expect("undo store")
		.hold(&held(account_id))
		.expect("hold submission");

	let (mut killed, stdin, tid) = spawn(root.path(), sink);
	// The spool sink writes nothing but the spool and the undo store, so every
	// storage call below the root is a cut point.
	let temporary = match sink {
		"spool" => root.path().to_path_buf(),
		_ => root.path().join("undo"),
	};
	let point = kill_release(&mut killed, stdin, tid, temporary, cut, &case);
	eprintln!("seed={SEED:#x} {case} reached {point}");

	let store = UndoStore::open(root.path(), MessageCrypto::disabled()).expect("reopen undo store");
	let pending = store
		.pending()
		.expect("list held submissions")
		.iter()
		.any(|(listed, _)| listed.id == ID);
	// Judged before the release time: the cancel is in time exactly when the
	// killed pass had not claimed the submission.
	let cancelled = match store.cancel(ID, Canceller::Operator, RELEASE_AT - 1) {
		Ok(()) => true,
		Err(CancelError::AlreadySent) => false,
		Err(error) => panic!("seed={SEED:#x} {case} cancel answered {error}"),
	};
	assert_eq!(
		cancelled, pending,
		"seed={SEED:#x} {case} the cancel answer disagrees with the held state"
	);

	let (mut restarted, stdin, _) = spawn(root.path(), sink);
	start(stdin);
	let status = restarted.0.wait().expect("reap restarted child");
	assert!(
		status.success(),
		"seed={SEED:#x} {case} restart failed: {status}"
	);

	let store = UndoStore::open(root.path(), MessageCrypto::disabled()).expect("reopen undo store");
	assert_eq!(
		store
			.held_by("tester", account_id)
			.expect("count held submissions"),
		0,
		"seed={SEED:#x} {case} a pending or claimed record is left"
	);
	let stored = delivered_copies(root.path(), sink);
	if cancelled {
		assert!(
			stored.is_empty(),
			"seed={SEED:#x} {case} a cancelled submission was delivered"
		);
	} else {
		assert_eq!(
			stored,
			BTreeMap::from([(1, 1)]),
			"seed={SEED:#x} {case} not delivered exactly once"
		);
	}
}

/// Kill the release at storage step `cut`, which lies after the hand-on to the
/// spool, then start a restart whose pass waits for its start line. While the
/// restarted child waits, the queue records a delivery to the recipient, and
/// the pass that follows must keep that record.
fn kill_then_republish(owned: bool, cut: usize) {
	let case = format!("owned={owned} cut={cut}");
	eprintln!("seed={SEED:#x} republish {case}");
	let root = tempfile::tempdir().expect("undo store");
	let account_id = owned.then(AccountId::new);
	UndoStore::open(root.path(), MessageCrypto::disabled())
		.expect("undo store")
		.hold(&held(account_id))
		.expect("hold submission");

	let (mut killed, stdin, tid) = spawn(root.path(), "spool");
	let temporary = root.path().to_path_buf();
	let point = kill_release(&mut killed, stdin, tid, temporary, cut, &case);
	eprintln!("seed={SEED:#x} republish {case} reached {point}");

	// `spawn` returns once the restarted child has put the claimed submission
	// back, so the queue's write lands before the pass that republishes it.
	let (mut restarted, stdin, _) = spawn(root.path(), "spool");
	let spool =
		FsSpool::open_audited(root.path(), MessageCrypto::disabled()).expect("reopen spool");
	spool
		.update_envelope(ID, |envelope| {
			envelope.set_recipient_state(
				"tester@epistle.test",
				RecipientState {
					status: RecipientStatus::Delivered,
					..RecipientState::default()
				},
			)
		})
		.expect("the kill came after the hand-on, so the entry exists");
	start(stdin);
	let status = restarted.0.wait().expect("reap restarted child");
	assert!(
		status.success(),
		"seed={SEED:#x} republish {case} restart failed: {status}"
	);

	let entry = spool.load(ID).expect("submission is published again");
	assert_eq!(
		entry.envelope.recipient_state("tester@epistle.test").status,
		RecipientStatus::Delivered,
		"seed={SEED:#x} republish {case} the republished envelope reset a delivered recipient"
	);
}

/// The cut points of one release in a fixed-seed shuffled order.
fn shuffled(rng: &mut u64, cuts: std::ops::Range<usize>) -> Vec<usize> {
	let mut cuts: Vec<usize> = cuts.collect();
	for n in (1..cuts.len()).rev() {
		cuts.swap(n, next(rng) as usize % (n + 1));
	}
	cuts
}

#[test]
fn a_release_killed_at_any_storage_step_leaves_one_spool_entry_or_none() {
	seed("undo-release-spool");
	let mut rng = SEED;
	for owned in [false, true] {
		for cut in shuffled(&mut rng, 0..spool_cuts(owned)) {
			kill_then_restart("spool", owned, cut);
		}
	}
}

#[test]
fn a_release_to_a_local_recipient_killed_at_any_storage_step_leaves_one_mailbox_copy_or_none() {
	seed("undo-release-routing");
	let mut rng = SEED;
	for owned in [false, true] {
		for cut in shuffled(&mut rng, 0..routing_cuts(owned)) {
			kill_then_restart("routing", owned, cut);
		}
	}
}

#[test]
fn a_restart_republishing_a_held_submission_keeps_the_recipient_state_of_the_queue() {
	seed("undo-release-republish");
	let mut rng = SEED;
	for owned in [false, true] {
		// Only a cut after the publication leaves an entry the queue can write to.
		for cut in shuffled(&mut rng, PUBLISHED_FROM..spool_cuts(owned)) {
			kill_then_republish(owned, cut);
		}
	}
}

//! A hand-on that fails part way: the recipients already served are not
//! served again, and each retry waits longer than the one before.

use super::harness::*;

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

/// Move the outbound spool aside and put a file where its directory was, so
/// that nothing can be queued for a remote recipient. Returns where the
/// directory went.
fn break_spool(rig: &Rig) -> std::path::PathBuf {
	let spool = rig.dir.path().join("spool");
	let away = rig.dir.path().join("spool-away");
	std::fs::rename(&spool, &away).expect("move the spool away");
	std::fs::write(&spool, b"").expect("break the spool");
	away
}

/// Put the spool back where it was.
fn mend_spool(rig: &Rig, away: &std::path::Path) {
	let spool = rig.dir.path().join("spool");
	std::fs::remove_file(&spool).expect("remove the file");
	std::fs::rename(away, &spool).expect("move the spool back");
}

#[test]
fn a_retry_hands_on_only_the_recipients_not_yet_served() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["bob@example.org", "carol@remote.example"]);
	let away = break_spool(&rig);
	// The remote copy is staged before any local one: while the queue cannot
	// take it, nobody is served.
	for now in [release_at, release_at + 2, release_at + 6] {
		let pass = rig.releaser.release_due(now).expect("pass");
		assert_eq!((pass.released, pass.waiting), (0, 1), "at {now}");
	}
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 0);
	assert!(
		rig.store.lookup(id).expect("lookup").is_some(),
		"still held"
	);
	mend_spool(&rig, &away);
	// The third failure waits eight seconds before the next attempt.
	let pass = rig.releaser.release_due(release_at + 14).expect("pass");
	assert_eq!(pass.released, 1);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
}

#[test]
fn the_rest_goes_out_once_the_spool_takes_it_and_bob_keeps_one_copy() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["bob@example.org", "carol@remote.example"]);
	let away = break_spool(&rig);
	assert_eq!(
		rig.releaser.release_due(release_at).expect("pass").waiting,
		1
	);
	assert_eq!(
		rig.releaser
			.release_due(release_at + 2)
			.expect("pass")
			.waiting,
		1
	);
	mend_spool(&rig, &away);
	// The second failure waits four seconds before the next attempt.
	let pass = rig.releaser.release_due(release_at + 6).expect("pass");
	assert_eq!(pass.released, 1);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
	assert_eq!(spool_ids(rig.dir.path()), vec![id]);
	assert!(rig.store.lookup(id).expect("lookup").is_none());
}

#[test]
fn each_failed_hand_on_waits_longer_than_the_one_before() {
	let rig = rig(ON);
	let (_, release_at) = submit(&rig, "alice", &["carol@remote.example"]);
	let _away = break_spool(&rig);
	let waiting = |now| rig.releaser.release_due(now).expect("pass").waiting;
	assert_eq!(waiting(release_at), 1);
	// The first failure waits two seconds, the second four.
	assert_eq!(waiting(release_at + 1), 0);
	assert_eq!(waiting(release_at + 2), 1);
	assert_eq!(waiting(release_at + 5), 0);
	assert_eq!(waiting(release_at + 6), 1);
}

/// A submission the sink keeps refusing is given up on only once it is more
/// than a day past its release time, and its sender is told then, once.
#[test]
fn a_submission_the_sink_keeps_refusing_is_given_up_after_a_day() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["carol@remote.example"]);
	let away = break_spool(&rig);
	let mut now = release_at;
	let mut last_waiting = None;
	loop {
		let pass = rig.releaser.release_due(now).expect("pass");
		if pass.refused == 1 {
			break;
		}
		assert_eq!(pass.waiting, 1, "at {now}");
		last_waiting = Some(now);
		now = rig.store.due(u64::MAX).expect("due")[0].release_at;
	}

	let last = last_waiting.expect("it waited before it was given up on");
	assert!(last - release_at <= 86_400, "still waiting at {last}");
	assert!(now - release_at > 86_400, "given up at {now}");
	assert!(rig.store.lookup(id).expect("lookup").is_none());
	assert!(rig.store.due(u64::MAX).expect("due").is_empty());
	mend_spool(&rig, &away);
	let notices = inbox_count(rig.dir.path(), "alice") + spool_ids(rig.dir.path()).len();
	assert_eq!(notices, 1, "the sender is told once");
}

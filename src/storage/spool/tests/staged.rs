//! Queuing in two steps: a staged entry is not in the queue until it is
//! published.

use std::time::{Duration, SystemTime};

use uuid::Uuid;

use super::*;
use crate::smtp::sink::{MessageSink, Submission};

fn message() -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "alice@example.org".into(),
		recipients: vec!["bob@remote.example".into()],
		data: b"Subject: hi\r\n\r\nhello\r\n".to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

fn spool_with_staged() -> (tempfile::TempDir, FsSpool, Uuid) {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let id = Uuid::now_v7();
	spool
		.submit_released(
			message(),
			id,
			"alice",
			&Submission::default(),
			&mut Vec::new(),
		)
		.expect("stage");
	(dir, spool, id)
}

#[test]
fn a_staged_entry_is_not_in_the_queue_nor_a_leftover() {
	let (_dir, spool, id) = spool_with_staged();
	assert!(spool.list().expect("list").is_empty());
	assert!(spool.leftovers(10).expect("leftovers").is_empty());
	assert_eq!(spool.sweep_envelope_rewrites().expect("sweep"), 0);
	// It is about to be queued: it does not count as absent.
	let busy = spool.while_absent(id, || Ok(())).expect_err("held");
	assert_eq!(busy.kind(), std::io::ErrorKind::AlreadyExists);
}

#[test]
fn publishing_queues_it_once() {
	let (_dir, spool, id) = spool_with_staged();
	spool.publish_released(id).expect("publish");
	assert_eq!(spool.list().expect("list"), vec![id]);
	spool.publish_released(id).expect("publish again");
	spool.remove(id).expect("remove");
	spool.publish_released(id).expect("publish after removal");
	assert!(spool.list().expect("list").is_empty());
}

#[test]
fn publishing_cut_between_its_renames_is_finished() {
	let (dir, spool, id) = spool_with_staged();
	let root = dir.path().join("spool");
	std::fs::rename(
		root.join("tmp").join(format!("{id}.staged.eml")),
		root.join("new").join(format!("{id}.eml")),
	)
	.expect("first rename");
	spool.publish_released(id).expect("publish");
	assert_eq!(spool.load(id).expect("load").data, message().data);
}

#[test]
fn a_discarded_entry_is_never_queued() {
	let (_dir, spool, id) = spool_with_staged();
	spool.discard_released(id).expect("discard");
	spool.publish_released(id).expect("publish");
	assert!(spool.list().expect("list").is_empty());
}

#[test]
fn the_sweep_removes_only_old_entries_without_a_claim() {
	let (_dir, spool, id) = spool_with_staged();
	let later = SystemTime::now() + Duration::from_secs(60);
	assert_eq!(spool.sweep_held(&[id], later).expect("claimed"), 0);
	assert_eq!(
		spool
			.sweep_held(&[], SystemTime::UNIX_EPOCH)
			.expect("newer"),
		0
	);
	assert_eq!(spool.sweep_held(&[], later).expect("orphan"), 1);
	spool.publish_released(id).expect("publish");
	assert!(spool.list().expect("list").is_empty());
}

/// A plain transit leftover, with no staged mark, is not an orphan staged
/// entry: the sweep keeps it.
#[test]
fn the_sweep_keeps_a_transit_leftover_that_has_no_staged_mark() {
	let (dir, spool, _) = spool_with_staged();
	let leftover = dir
		.path()
		.join("spool")
		.join("tmp")
		.join(format!("{}.eml", Uuid::now_v7()));
	std::fs::write(&leftover, b"in transit").expect("write");
	let two_hours_ago = SystemTime::now() - Duration::from_secs(7_200);
	std::fs::File::options()
		.write(true)
		.open(&leftover)
		.expect("open")
		.set_modified(two_hours_ago)
		.expect("set the age");

	let later = SystemTime::now() + Duration::from_secs(60);
	assert_eq!(
		spool.sweep_held(&[], later).expect("sweep"),
		1,
		"the staged entry only"
	);
	assert!(leftover.exists());
}

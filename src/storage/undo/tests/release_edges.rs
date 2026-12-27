//! The ends of a release: every recipient already served, and a queue entry
//! that cannot be published.

use std::sync::Arc;

use super::harness::*;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MessageSink, SinkError, Submission};
use crate::storage::SplitDelivery;
use crate::storage::undo::Releaser;

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

/// A sink that no release may reach.
struct Untouched;

impl MessageSink for Untouched {
	fn deliver(&self, _message: AcceptedMessage) -> Result<(), SinkError> {
		panic!("nothing is delivered again")
	}

	fn submit_released(
		&self,
		_message: AcceptedMessage,
		_queue_id: uuid::Uuid,
		_account: &str,
		_submission: &Submission,
		_served: &mut Vec<String>,
	) -> Result<(), SinkError> {
		panic!("nothing is handed on again")
	}
}

#[test]
fn a_submission_with_every_recipient_served_is_recorded_and_not_handed_on() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["bob@example.org", "carol@remote.example"]);
	let due = rig.store.due(release_at).expect("due");
	let mut held = rig.store.claim(&due[0]).expect("claim").expect("held");
	held.served = held.message.recipients.clone();
	rig.store.requeue(&held, release_at).expect("back");
	let releaser = Releaser::new(Arc::clone(&rig.store), Arc::new(Untouched), style());

	let pass = releaser.release_due(release_at).expect("pass");

	assert_eq!((pass.released, pass.waiting, pass.refused), (1, 0, 0));
	assert!(rig.store.lookup(id).expect("lookup").is_none());
}

#[test]
fn a_claim_in_handed_that_cannot_be_published_waits_there() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["carol@remote.example"]);
	let routing: Arc<dyn MessageSink> =
		Arc::new(SplitDelivery::new(rig.dir.path(), directory()).expect("routing"));
	let due = rig.store.due(release_at).expect("due");
	let held = rig.store.claim(&due[0]).expect("claim").expect("held");
	routing
		.submit_released(
			held.message.clone(),
			held.id,
			&held.account,
			&held.submission,
			&mut Vec::new(),
		)
		.expect("staged");
	rig.store.hand_over(&held).expect("hand over");
	let releaser = Releaser::new(Arc::clone(&rig.store), routing, style());
	// The spool directory replaced by a file: the entry cannot be published.
	let spool = rig.dir.path().join("spool");
	let away = rig.dir.path().join("spool-away");
	std::fs::rename(&spool, &away).expect("move the spool away");
	std::fs::write(&spool, b"").expect("break the spool");

	let pass = releaser.release_recovered(release_at);

	assert_eq!((pass.released, pass.waiting), (0, 1));
	assert_eq!(rig.store.handed().expect("handed").len(), 1, "it stays");

	std::fs::remove_file(&spool).expect("remove the file");
	std::fs::rename(&away, &spool).expect("move the spool back");
	let pass = releaser.release_due(release_at).expect("pass");

	assert_eq!(pass.released, 1);
	assert!(rig.store.handed().expect("handed").is_empty());
	assert_eq!(spool_ids(rig.dir.path()), vec![id]);
}

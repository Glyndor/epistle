//! Undo send at start-up: open the held submissions, put the holding sink in
//! front of the submission path when some scope holds anything, and start the
//! releaser.

use std::sync::Arc;

use crate::config::Config;
use crate::directory_store::DirectoryHandle;
use crate::smtp::sink::MessageSink;
use crate::storage::MessageCrypto;
use crate::storage::undo::{NoticeStyle, Releaser, UndoPolicy, UndoSink, UndoStore};

/// The sink submissions go through, with `routing` (the sink that delivers
/// local mail and queues the rest) behind it, and the releaser to
/// [`start`].
///
/// The releaser runs whether or not anything is configured to hold: a
/// submission held before the delay was turned off, or before a restart, is
/// still on disk and still goes out at its time. With every delay at zero
/// the sink is `routing` itself, and a submission is handled the instant it
/// is accepted, as it was before undo send existed.
pub(super) fn wrap(
	config: &Config,
	crypto: &MessageCrypto,
	directory: &DirectoryHandle,
	routing: Arc<dyn MessageSink>,
) -> std::io::Result<(Arc<dyn MessageSink>, Arc<Releaser>)> {
	let store = Arc::new(UndoStore::open(&config.data_dir, crypto.clone())?);
	let identification = crate::smtp::identification::Policy::from_config(config);
	let releaser = Arc::new(Releaser::new(
		Arc::clone(&store),
		Arc::clone(&routing),
		NoticeStyle {
			hostname: config.hostname.clone(),
			auto_submitted: identification.system_auto_submitted,
			auto_response_suppress: identification.system_auto_response_suppress,
		},
	));
	let policy = UndoPolicy::from_config(config);
	if policy.is_off() {
		return Ok((routing, releaser));
	}
	let sink = UndoSink::new(routing, store, policy, directory.clone());
	Ok((Arc::new(sink), releaser))
}

/// Release what an earlier process left claimed, beside the listeners, then
/// release what becomes due for as long as the server runs. Called once the
/// privileges are dropped, since it writes mail. It does not wait for the
/// recovery: the listeners are bound and start answering while held
/// submissions are put back (see [`Releaser::release_recovered`]).
pub(super) fn start(releaser: Arc<Releaser>) {
	let recovering = Arc::clone(&releaser);
	let now = crate::storage::delivery_log::now_epoch();
	drop(tokio::task::spawn_blocking(move || {
		recovering.release_recovered(now);
	}));
	releaser.spawn();
}

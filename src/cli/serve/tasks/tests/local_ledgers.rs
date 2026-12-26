//! A server on the local blob backend removes the usage ledgers a remote
//! backend left in the data directory, and does it off the runtime thread.

use crate::cli::serve::tasks::sweeps::discard_local_ledgers;
use crate::storage::BlobAccount;
use crate::storage::blob_usage::{known_bytes, record};

#[tokio::test]
async fn a_ledger_left_by_a_remote_backend_is_removed() {
	let dir = tempfile::tempdir().expect("data directory");
	let account = BlobAccount::new("alice").expect("account");
	record(dir.path(), &account, uuid::Uuid::now_v7(), 30).expect("ledger");
	assert_eq!(known_bytes(dir.path(), &account), 30);
	discard_local_ledgers(dir.path().to_path_buf())
		.await
		.expect("discard");
	assert_eq!(known_bytes(dir.path(), &account), 0);
}

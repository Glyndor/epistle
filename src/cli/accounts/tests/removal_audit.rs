//! The audit lines of `epistle account remove`.

use std::sync::Arc;

use super::*;
use crate::antispam::corpus::BayesStore;
use crate::cli::tests::operations::dispatch::config_at;
use crate::storage::audit_log::{AuditLog, scoped};

/// Remove `alice`, with a corpus store that cannot be reached when asked, and answer with the lines
/// stored and her pseudonym.
fn removed_with(corpus_unreachable: bool) -> (Vec<serde_json::Value>, String) {
	let dir = tempfile::tempdir().expect("tempdir");
	let file = config_at(dir.path());
	let config = Config::load(file.path()).expect("load config");
	let store = Arc::new(
		AccountStore::open(
			dir.path(),
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("store"),
	);
	crate::test_support::accounts::add(&store, "alice");
	let id = store.account_id("alice").expect("an id");
	let spool = FsSpool::open(dir.path()).expect("spool");
	let runtime = tokio::runtime::Runtime::new().expect("runtime");
	// A pool that never connects, so that the purge of the corpus fails.
	let bayes = corpus_unreachable.then(|| {
		let pool = runtime.block_on(async {
			sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/none").expect("lazy pool")
		});
		let mut key = [0u8; 32];
		key[..16].copy_from_slice(uuid::Uuid::now_v7().as_bytes());
		BayesStore::with_key(pool, key)
	});
	{
		let _log = scoped(Some(AuditLog::new(dir.path())));
		let mut out = Vec::new();
		let mut err = Vec::new();
		let _ = remove_with_bayes(
			&runtime,
			&store,
			&spool,
			&config,
			"alice",
			QueuePolicy::Drain,
			bayes.as_ref(),
			&mut out,
			&mut err,
			false,
		);
	}
	let lines = std::fs::read_dir(dir.path().join("audit"))
		.expect("audit folder")
		.flat_map(|entry| {
			std::fs::read_to_string(entry.expect("entry").path())
				.expect("read")
				.lines()
				.map(|line| serde_json::from_str(line).expect("a JSON line"))
				.collect::<Vec<serde_json::Value>>()
		})
		.collect();
	// Derived after the removal: another test of the process may install the key while it runs, and
	// the pseudonym has to be under the key the line was written with.
	(lines, crate::log_id::of(&id))
}

fn only<'a>(lines: &'a [serde_json::Value], event: &str) -> &'a serde_json::Value {
	assert_eq!(lines.len(), 1, "{lines:?}");
	assert_eq!(lines[0]["event"], event, "{lines:?}");
	&lines[0]
}

#[test]
fn a_removal_stores_the_domain_of_the_account_and_no_address() {
	let (lines, alice) = removed_with(false);
	let line = only(&lines, "account.removed");
	assert_eq!(line["account"], alice.as_str(), "{line}");
	assert_eq!(line["domain"], "example.org", "{line}");
	assert!(!line.to_string().contains('@'), "{line}");
}

#[test]
fn a_removal_that_fails_half_way_stores_one_incomplete_line() {
	let (lines, alice) = removed_with(true);
	let line = only(&lines, "account.removal_incomplete");
	assert_eq!(line["account"], alice.as_str(), "{line}");
	assert_eq!(line["domain"], "example.org", "{line}");
	assert_eq!(line["source"], "cli", "{line}");
}

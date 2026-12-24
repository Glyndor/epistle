//! Recovery of the watcher's reloads: a failed reload is tried again for the
//! same bytes, a version that does not parse is kept apart and never
//! published, and the first pass applies what changed while the server
//! was starting.

use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::directory_store::file_watcher::{
	ApiKeyReloader, FileWatcher, PollEvent, PollTarget, reload_fingerprint,
};
use crate::directory_store::{AccountStore, DynamicAccount, StoreError, read_reload_status};
use crate::smtp::address::Address;
use crate::smtp::auth::tests::base::{fixture_password, hash};
use crate::smtp::directory::Resolution;
use crate::storage::write_secret;

const KEYS: &str = "api_keys.toml";

/// An API key reloader that fails with an I/O error for its first
/// `io_failures` calls, rejects a file whose text starts with `bad`, and
/// otherwise keeps the lines of the file as its running keys.
#[derive(Default)]
struct FakeKeys {
	calls: AtomicUsize,
	io_failures: AtomicUsize,
	running: Mutex<Vec<String>>,
}

impl FakeKeys {
	fn calls(&self) -> usize {
		self.calls.load(Ordering::SeqCst)
	}

	fn running(&self) -> Vec<String> {
		self.running.lock().expect("running keys").clone()
	}
}

impl ApiKeyReloader for FakeKeys {
	fn reload_api_keys(&self, path: &Path) -> Result<(), StoreError> {
		self.calls.fetch_add(1, Ordering::SeqCst);
		if self.io_failures.load(Ordering::SeqCst) > 0 {
			self.io_failures.fetch_sub(1, Ordering::SeqCst);
			return Err(StoreError::Io(std::io::Error::other(
				"temporary read failure",
			)));
		}
		let text = std::fs::read_to_string(path).unwrap_or_default();
		if text.starts_with("bad") {
			return Err(StoreError::Invalid(
				"api_keys.toml does not parse".to_string(),
			));
		}
		*self.running.lock().expect("running keys") = text.lines().map(str::to_string).collect();
		Ok(())
	}
}

fn open_store(dir: &Path) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store")
}

fn dynamic(name: &str, address: &str) -> DynamicAccount {
	DynamicAccount {
		name: name.to_string(),
		addresses: vec![address.to_string()],
		password_hash: hash(fixture_password()),
		..DynamicAccount::default()
	}
}

fn keys_watcher(dir: &Path, store: Arc<AccountStore>, keys: &Arc<FakeKeys>) -> FileWatcher {
	FileWatcher::new(dir.to_path_buf(), store)
		.with_api_keys(Arc::clone(keys) as Arc<dyn ApiKeyReloader>)
}

fn resolves(store: &AccountStore, raw: &str) -> Resolution {
	store
		.handle()
		.current()
		.resolve(&Address::parse(raw).expect("address"))
}

/// A store with a key file holding `k1` and `k2`, whose first pass has
/// already applied it.
fn applied_keys() -> (tempfile::TempDir, Arc<FakeKeys>, FileWatcher) {
	let dir = tempfile::tempdir().expect("tempdir");
	write_secret(&dir.path().join(KEYS), b"k1\nk2").expect("write keys");
	let keys = Arc::new(FakeKeys::default());
	let mut watcher = keys_watcher(dir.path(), Arc::new(open_store(dir.path())), &keys);
	watcher.poll();
	assert_eq!(keys.running(), ["k1", "k2"]);
	(dir, keys, watcher)
}

#[test]
fn a_failed_reload_is_tried_again_for_the_same_bytes() {
	let (dir, keys, mut watcher) = applied_keys();
	let calls_before = keys.calls();

	// The replacement drops k2, and its first reload fails with an I/O error.
	write_secret(&dir.path().join(KEYS), b"k1").expect("rewrite keys");
	keys.io_failures.store(1, Ordering::SeqCst);
	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::BadParse(PollTarget::ApiKeys)),
		"the failed reload must be reported: {report:?}",
	);

	// The next poll, with the same bytes, tries again and applies them.
	watcher.poll();
	assert_eq!(
		keys.calls() - calls_before,
		2,
		"the failed version must be reloaded again",
	);
	assert_eq!(keys.running(), ["k1"], "the removed key must be gone");
}

#[test]
fn a_failed_version_is_not_published_as_loaded() {
	let (dir, keys, mut watcher) = applied_keys();
	let old = reload_fingerprint(&dir.path().join(KEYS)).expect("applied fingerprint");
	write_secret(&dir.path().join(KEYS), b"k1").expect("rewrite keys");
	let new = reload_fingerprint(&dir.path().join(KEYS)).expect("new fingerprint");

	// Two failing reloads: the second poll also fails, and the file
	// accounts.toml loads in it, which rewrites the status.
	keys.io_failures.store(2, Ordering::SeqCst);
	watcher.poll();
	write_secret(&dir.path().join("accounts.toml"), b"# touched\n").expect("write accounts");
	watcher.poll();
	let status = read_reload_status(dir.path()).expect("status");
	assert!(
		status.matches(KEYS, Some(old)),
		"the status must keep the applied version while the new one fails",
	);
	assert!(
		!status.matches(KEYS, Some(new)),
		"a version that failed to reload must not be published as loaded",
	);

	// Once the reload works, the status carries the new version.
	keys.io_failures.store(0, Ordering::SeqCst);
	watcher.poll();
	let status = read_reload_status(dir.path()).expect("status");
	assert!(status.matches(KEYS, Some(new)));
	assert_eq!(keys.running(), ["k1"]);
}

#[test]
fn a_version_that_does_not_parse_is_parsed_once_and_never_published() {
	let (dir, keys, mut watcher) = applied_keys();
	let calls_before = keys.calls();
	write_secret(&dir.path().join(KEYS), b"bad key file").expect("write bad keys");
	let bad = reload_fingerprint(&dir.path().join(KEYS)).expect("bad fingerprint");

	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::BadParse(PollTarget::ApiKeys)),
		"the parse failure must be reported: {report:?}",
	);
	for _ in 0..3 {
		let report = watcher.poll();
		assert!(
			!report
				.events
				.contains(&PollEvent::BadParse(PollTarget::ApiKeys)),
			"the same bad version must not be reported again: {report:?}",
		);
	}
	assert_eq!(
		keys.calls() - calls_before,
		1,
		"a version that does not parse must be parsed once",
	);

	// Another file loads, which rewrites the status: the bad version is not in it.
	write_secret(&dir.path().join("accounts.toml"), b"# touched\n").expect("write accounts");
	watcher.poll();
	let status = read_reload_status(dir.path()).expect("status");
	assert!(
		!status.matches(KEYS, Some(bad)),
		"a version that does not parse must not be published as loaded",
	);

	// The corrected file is applied on the next poll.
	write_secret(&dir.path().join(KEYS), b"k3").expect("write fixed keys");
	watcher.poll();
	assert_eq!(keys.running(), ["k3"]);
}

#[test]
fn an_account_disabled_after_the_store_opened_is_disabled_after_the_first_pass() {
	let dir = tempfile::tempdir().expect("tempdir");
	let server = Arc::new(open_store(dir.path()));
	server
		.add(dynamic("bob", "bob@example.org"))
		.expect("add bob");
	// A sibling process disables bob after the server opened the store and
	// before the watcher is built.
	let sibling = open_store(dir.path());
	sibling.set_disabled("bob", true).expect("disable bob");

	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&server));
	watcher.poll();
	assert!(
		server.set_disabled("bob", true).expect("bob is known"),
		"the first pass must apply the disable made before the watcher started",
	);
}

#[test]
fn a_store_file_removed_before_the_watcher_starts_is_applied_as_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let server = Arc::new(open_store(dir.path()));
	server
		.add(dynamic("bob", "bob@example.org"))
		.expect("add bob");
	std::fs::remove_file(dir.path().join("accounts.toml")).expect("remove accounts.toml");

	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&server));
	watcher.poll();
	assert_eq!(
		resolves(&server, "bob@example.org"),
		Resolution::UnknownUser,
		"a file removed before the start must empty the store",
	);
}

#[test]
fn a_start_with_nothing_changed_keeps_every_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let server = Arc::new(open_store(dir.path()));
	server
		.add(dynamic("bob", "bob@example.org"))
		.expect("add bob");
	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&server));
	watcher.poll();

	let report = watcher.poll();
	for event in &report.events {
		assert!(
			matches!(event, PollEvent::Unchanged(_) | PollEvent::Absent(_)),
			"nothing changed, so nothing is reloaded: {event:?}",
		);
	}
	assert_eq!(
		resolves(&server, "bob@example.org"),
		Resolution::Account("bob".to_string()),
	);
	let status = read_reload_status(dir.path()).expect("status");
	assert!(status.matches(
		"accounts.toml",
		reload_fingerprint(&dir.path().join("accounts.toml")),
	));
}

const ALIASES: &str = "aliases.json";
const MASKED: &str = "masked.json";
const TEAM: &str = "team@example.org";

fn masked_count(store: &AccountStore) -> usize {
	store
		.masked_handle()
		.read()
		.expect("masked lock")
		.entries()
		.count()
}

fn status_has_absent(dir: &Path, name: &str) -> bool {
	read_reload_status(dir).expect("status").files.get(name) == Some(&None)
}

/// A store whose `team@example.org` alias is disabled, and whose first pass
/// has been applied.
fn disabled_alias_watched(dir: &Path) -> (Arc<AccountStore>, FileWatcher) {
	let store = Arc::new(open_store(dir));
	store.set_alias_enabled(TEAM, false).expect("disable team");
	let mut watcher = FileWatcher::new(dir.to_path_buf(), Arc::clone(&store));
	watcher.poll();
	assert!(store.alias_is_disabled(TEAM));
	(store, watcher)
}

#[test]
fn aliases_removed_while_running_is_applied_as_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, mut watcher) = disabled_alias_watched(dir.path());
	std::fs::remove_file(dir.path().join(ALIASES)).expect("remove aliases.json");

	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::Loaded(PollTarget::Aliases)),
		"the removal must be applied: {report:?}",
	);
	assert!(!store.alias_is_disabled(TEAM));
	assert!(status_has_absent(dir.path(), ALIASES));
}

#[test]
fn aliases_removed_before_the_first_pass_is_applied_as_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = Arc::new(open_store(dir.path()));
	store.set_alias_enabled(TEAM, false).expect("disable team");
	std::fs::remove_file(dir.path().join(ALIASES)).expect("remove aliases.json");

	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&store));
	watcher.poll();
	assert!(!store.alias_is_disabled(TEAM));
	assert!(status_has_absent(dir.path(), ALIASES));
}

#[test]
fn masked_removed_while_running_is_applied_as_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = Arc::new(open_store(dir.path()));
	store
		.add_masked("bob", "promo", "example.org", 0)
		.expect("add masked address");
	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&store));
	watcher.poll();
	assert_eq!(masked_count(&store), 1);

	std::fs::remove_file(dir.path().join(MASKED)).expect("remove masked.json");
	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::Loaded(PollTarget::Masked)),
		"the removal must be applied: {report:?}",
	);
	assert_eq!(masked_count(&store), 0);
	assert!(status_has_absent(dir.path(), MASKED));
}

#[test]
fn masked_removed_before_the_first_pass_is_applied_as_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = Arc::new(open_store(dir.path()));
	store
		.add_masked("bob", "promo", "example.org", 0)
		.expect("add masked address");
	std::fs::remove_file(dir.path().join(MASKED)).expect("remove masked.json");

	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&store));
	watcher.poll();
	assert_eq!(masked_count(&store), 0);
	assert!(status_has_absent(dir.path(), MASKED));
}

#[test]
fn a_present_empty_json_store_is_rejected_and_keeps_the_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, mut watcher) = disabled_alias_watched(dir.path());
	let applied = reload_fingerprint(&dir.path().join(ALIASES)).expect("applied fingerprint");
	write_secret(&dir.path().join(ALIASES), b"").expect("write empty aliases.json");
	let empty = reload_fingerprint(&dir.path().join(ALIASES)).expect("empty fingerprint");

	// accounts.toml loads in the same poll, which rewrites the status.
	write_secret(&dir.path().join("accounts.toml"), b"# touched\n").expect("write accounts");
	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::BadParse(PollTarget::Aliases)),
		"an empty existing file must be rejected: {report:?}",
	);
	assert!(
		store.alias_is_disabled(TEAM),
		"a rejected file must keep the state in memory",
	);
	let status = read_reload_status(dir.path()).expect("status");
	assert!(status.matches(ALIASES, Some(applied)));
	assert!(
		!status.matches(ALIASES, Some(empty)),
		"a rejected empty file must not be published as loaded",
	);

	// The same empty file is not parsed again.
	let report = watcher.poll();
	assert!(
		!report
			.events
			.contains(&PollEvent::BadParse(PollTarget::Aliases))
	);
}

#[test]
fn a_present_empty_masked_file_is_rejected_and_keeps_the_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = Arc::new(open_store(dir.path()));
	store
		.add_masked("bob", "promo", "example.org", 0)
		.expect("add masked address");
	let mut watcher = FileWatcher::new(dir.path().to_path_buf(), Arc::clone(&store));
	watcher.poll();

	write_secret(&dir.path().join(MASKED), b"").expect("write empty masked.json");
	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::BadParse(PollTarget::Masked)),
		"an empty existing file must be rejected: {report:?}",
	);
	assert_eq!(masked_count(&store), 1, "a rejected file keeps the state");
}

#[test]
fn a_second_bad_version_is_parsed_again_and_a_later_good_one_applies() {
	let (dir, keys, mut watcher) = applied_keys();
	let calls_before = keys.calls();
	write_secret(&dir.path().join(KEYS), b"bad one").expect("write first bad keys");
	watcher.poll();

	// Another bad version has another fingerprint, so it is parsed again.
	write_secret(&dir.path().join(KEYS), b"bad two").expect("write second bad keys");
	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::BadParse(PollTarget::ApiKeys)),
		"the second bad version must be reported: {report:?}",
	);
	assert_eq!(
		keys.calls() - calls_before,
		2,
		"each bad version is parsed once",
	);

	write_secret(&dir.path().join(KEYS), b"k9").expect("write fixed keys");
	let report = watcher.poll();
	assert!(
		report
			.events
			.contains(&PollEvent::Loaded(PollTarget::ApiKeys)),
		"the fixed version must be applied: {report:?}",
	);
	assert_eq!(keys.running(), ["k9"]);
}

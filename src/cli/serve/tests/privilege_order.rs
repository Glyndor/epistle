//! No listener serves a connection before the privileges are dropped.
//!
//! The sockets are bound as root, for the low ports, and the runtime has many
//! threads: a `tokio::spawn` of the task that serves a listener starts it on
//! a worker at once, so a spawn before `drop_privileges` accepts and serves
//! with euid 0 until the main thread reaches the drop. The listener futures
//! are collected and spawned after it. These tests read the sources, because
//! the window is a few instructions wide and no run of the server can be made
//! to land in it.

const SERVE: &str = include_str!("../mod.rs");
const STORE_LEASE: &str = include_str!("../data/store_lease.rs");
const LISTENERS: &str = include_str!("../listeners.rs");
const WEBDAV: &str = include_str!("../webdav.rs");
const TASKS: &str = include_str!("../tasks/mod.rs");
const API_LISTENER: &str = include_str!("../api_listener.rs");
const BACKGROUND: &str = include_str!("../background.rs");
const FILE_WATCH: &str = include_str!("../lifecycle/file_watch.rs");

#[test]
fn serve_spawns_nothing_before_it_drops_the_privileges() {
	let drop_at = SERVE
		.find("drop_privileges(")
		.expect("serve drops the privileges");
	let before = &SERVE[..drop_at];
	assert!(
		!before.contains("tokio::spawn"),
		"a task is spawned in serve before drop_privileges"
	);
	// And it does spawn the listeners, after the drop.
	assert!(
		SERVE[drop_at..].contains("tokio::spawn"),
		"the listener tasks are spawned after the drop"
	);
}

#[test]
fn the_helpers_that_build_a_listener_return_the_future_and_do_not_spawn_it() {
	for (name, source) in [
		("listeners.rs", LISTENERS),
		("webdav.rs", WEBDAV),
		("tasks/mod.rs", TASKS),
	] {
		assert!(
			!source.contains("tokio::spawn"),
			"{name} spawns a listener task: it has to return the future and let serve spawn it after the drop"
		);
	}
}

#[test]
fn the_files_the_start_writes_are_made_after_the_drop() {
	let drop_at = SERVE
		.find("drop_privileges(")
		.expect("serve drops the privileges");
	for call in ["prepare_data_dir(", "spawn_threads_upgrade("] {
		let at = SERVE
			.find(call)
			.unwrap_or_else(|| panic!("serve calls {call}"));
		assert!(
			at > drop_at,
			"{call} runs before drop_privileges: the files it writes would belong to root"
		);
	}
	assert_eq!(
		API_LISTENER.matches("threads::upgrade").count(),
		1,
		"the threads pass is started by its helper alone, which serve calls after the drop"
	);
}

#[test]
fn no_pass_that_writes_under_the_data_directory_starts_before_the_drop() {
	let drop_at = SERVE
		.find("drop_privileges(")
		.expect("serve drops the privileges");
	for call in [
		"lease.settle(",
		"fill_ids::run(",
		"file_watch::spawn(",
		"background::spawn(",
		"background::start_before_mail(",
		"background::start_alarms(",
	] {
		let at = SERVE
			.find(call)
			.unwrap_or_else(|| panic!("serve calls {call}"));
		assert!(at > drop_at, "{call} runs before drop_privileges");
	}
	assert!(
		STORE_LEASE.contains("adopt_folders::layout("),
		"the account folders are moved from store_lease.rs"
	);
	assert!(
		FILE_WATCH.contains(".spawn(crate::directory_store::reload_status::POLL_INTERVAL)"),
		"the file watcher polls from file_watch.rs"
	);
	assert!(
		!API_LISTENER.contains("spawn_remote_blob_upkeep"),
		"the API state is built before the drop: the upkeep of the ledgers cannot start there"
	);
	assert!(BACKGROUND.contains("tasks::spawn_remote_blob_upkeep("));
	assert!(BACKGROUND.contains("search::indexer::spawn("));
}

/// The `[dns]` credential of the DKIM rotations may be a file only root can
/// read: it is read before the drop, as the other secrets are.
#[test]
fn the_rotations_are_made_before_the_drop() {
	let drop_at = SERVE
		.find("drop_privileges(")
		.expect("serve drops the privileges");
	let made = SERVE
		.find("tasks::prepare_rotations(")
		.expect("serve makes the rotations");
	assert!(made < drop_at, "the credential is read after the drop");
}
/// The identity of the service user is taken while the configuration is
/// loaded, before the runtime and its threads exist, and no child process is
/// started before the drop.
#[test]
fn the_service_identity_is_taken_before_any_thread_and_no_child_starts_before_the_drop() {
	let run = include_str!("../run.rs");
	assert!(run.contains("load_in_two_steps(path"));
	assert!(run.contains("privdrop::identity::enter("));
	let drop_at = SERVE
		.find("drop_privileges(")
		.expect("serve drops the privileges");
	let child = SERVE.find("check_drift(").expect("the clock is checked");
	assert!(child > drop_at, "timedatectl would run as root");
}

#[test]
fn the_dnsbl_probe_is_prepared_before_the_drop_and_started_after_it() {
	let drop_at = SERVE
		.find("drop_privileges(")
		.expect("serve drops the privileges");
	let new_at = SERVE
		.find("tasks::DnsblChecks::new(")
		.expect("serve prepares the blocklist checks");
	assert!(
		new_at < drop_at,
		"the blocklist checks are prepared after drop_privileges"
	);
	let start_at = SERVE
		.find("dnsbl.start()")
		.expect("serve starts the blocklist checks");
	assert!(
		start_at > drop_at,
		"the blocklist probe is spawned before drop_privileges"
	);
	let own_ip_spawns = [SERVE, TASKS, BACKGROUND]
		.iter()
		.map(|source| source.matches("spawn_own_ip_blocklist(").count())
		.sum::<usize>();
	assert_eq!(
		own_ip_spawns, 1,
		"the own IP check is spawned from one place only"
	);
}

#[test]
fn the_directory_loads_are_made_before_the_settle_and_the_refreshes_after_it() {
	let settle_at = SERVE
		.find("lease.settle(")
		.expect("serve settles the lease");
	for call in ["tasks::load_sql_directory(", "tasks::load_ldap_directory("] {
		let at = SERVE
			.find(call)
			.unwrap_or_else(|| panic!("serve calls {call}"));
		assert!(
			at < settle_at,
			"{call} runs after the settle: the folder pass needs the directory identifiers"
		);
	}
	// A refresh writes the external identifier registry, and the settle gives the
	// lease up for an instant: the refreshes start only once it is settled.
	for call in ["tasks::spawn_sql_refresh(", "tasks::spawn_ldap_refresh("] {
		let at = SERVE
			.find(call)
			.unwrap_or_else(|| panic!("serve calls {call}"));
		assert!(at > settle_at, "{call} starts before the lease is settled");
	}
}

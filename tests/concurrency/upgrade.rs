//! The start after an upgrade: a rotation that an older release left in the
//! middle of its changes is finished by the next run of the current binary.
//!
//! Invariant: from the frozen state of the first journal format, a SIGKILL at
//! any write, sync or rename under the data directory leaves a state from
//! which the next `epistle rotate --all --yes` finishes the rotation the
//! journal decided on. It leaves one API key with the decided hash, and removes
//! the journal and the secrets file. The key is not rotated a second time.
//!
//! The secret the frozen secrets file holds is handed over once, by one of the
//! two runs. A run prints its secrets before it removes their file and archives
//! the journal, so a run killed while it archives has already handed it over,
//! and the next one has nothing left to print.
//!
//! The kill uses the crash tracer of `crash_trace`, which stops the run at each
//! storage call of its main thread. The run has no input to hold it, so the
//! tracer is armed right after the process starts; a run that finishes before
//! the tracer is armed fails the case with the tracer's error. Removals are not
//! cut points of the tracer, so a kill between two removals is not exercised.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use super::cli;
use super::crash_trace;
use super::support::*;

/// The most storage calls the run is allowed to make in the sweep.
const MAX_CUTS: usize = 200;

/// The state the previous release left: a rotation journal of the first
/// format and its secrets, written by hand, and the hash the journal decided
/// for the API key `ci`.
const FIXTURES: &str = concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/contracts/testdata/rotate-v1"
);
const SECRET: &str = "rotation-contract-secret";
const NEW_HASH: &str = "sha256:a852e0dad72b5a9a9a4b6aba3173b9db4730776ef3677b66057068f8d7facab3";
const OLD_HASH: &str = "sha256:a780570cfa536f4e303c505297bd6570cf3c581a49d224435aa544a73253546c";

/// A data directory holding the API key at its old hash and the frozen run
/// that was cut short, with the configuration naming it.
struct Store {
	_root: tempfile::TempDir,
	config: PathBuf,
	data: PathBuf,
}

impl Store {
	fn new() -> Self {
		let root = tempfile::tempdir().expect("root");
		let base = root.path();
		let data = base.join("data");
		std::fs::create_dir_all(data.join("rotate")).expect("rotation directory");
		let data = data.canonicalize().expect("data directory");
		let config = base.join("epistle.toml");
		let data_text = data.to_str().expect("UTF-8 path");
		write_private(
			&config,
			format!(
				"hostname = 'mail.example.org'\ndata_dir = {data_text:?}\ndomains = ['example.org']\n\n\
				 [[listeners]]\nkind = 'smtp'\naddr = '0.0.0.0'\n"
			)
			.as_bytes(),
		);
		let keys = format!(
			"[[keys]]\nlabel = \"ci\"\nhash = \"{OLD_HASH}\"\nscopes = [\"read\"]\ndomains = []\n"
		);
		write_private(&data.join("api_keys.toml"), keys.as_bytes());
		write_private(
			&data.join("rotate").join("journal.json"),
			&frozen("journal.json"),
		);
		write_private(
			&data.join("rotate").join("secrets.json"),
			&frozen("secrets.json"),
		);
		Store {
			_root: root,
			config,
			data,
		}
	}
}

fn write_private(path: &Path, bytes: &[u8]) {
	use std::os::unix::fs::PermissionsExt;
	std::fs::write(path, bytes).expect("write file");
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
		.expect("owner-only file");
}

fn frozen(name: &str) -> Vec<u8> {
	std::fs::read(Path::new(FIXTURES).join(name)).expect("frozen fixture")
}

/// The hashes of the API keys in the store of `data`, in file order.
fn key_hashes(data: &Path) -> Vec<String> {
	let text = std::fs::read_to_string(data.join("api_keys.toml")).expect("key store");
	let table: toml::Table = text.parse().expect("key store parses");
	table["keys"]
		.as_array()
		.expect("keys")
		.iter()
		.map(|key| key["hash"].as_str().expect("hash").to_string())
		.collect()
}

/// After a run that finished: the journal and the secrets file are gone, the
/// record of the run is kept, and the one API key holds the decided hash.
fn finished_state(store: &Store, cut: usize) {
	let dir = store.data.join("rotate");
	assert!(
		!dir.join("journal.json").exists(),
		"seed={SEED:#x} cut={cut}: the journal was kept"
	);
	assert!(
		!dir.join("secrets.json").exists(),
		"seed={SEED:#x} cut={cut}: the secrets file was kept"
	);
	assert!(
		dir.join("last-run.json").exists(),
		"seed={SEED:#x} cut={cut}: the run left no record"
	);
	assert_eq!(
		key_hashes(&store.data),
		vec![NEW_HASH.to_string()],
		"seed={SEED:#x} cut={cut}: the API key does not hold the decided hash, once"
	);
}

/// The secrets in the `--json` result a run printed; a run killed before its
/// report printed nothing.
fn handed_over(printed: &[u8]) -> Vec<serde_json::Value> {
	if printed.is_empty() {
		return Vec::new();
	}
	let result: serde_json::Value = serde_json::from_slice(printed).expect("one JSON object");
	result["secrets"].as_array().expect("secrets").clone()
}

/// The next run after a kill at `cut` continues the journal and leaves the
/// state of a finished run. Between the killed run, which printed `printed`,
/// and this one the frozen secret is handed over once.
fn next_run_finishes(store: &Store, cut: usize, printed: &[u8]) {
	let config = store.config.to_str().expect("UTF-8 path");
	let output = cli::run(&["rotate", "--all", "--yes", "--json", "--config", config]);
	assert!(
		output.status.success(),
		"seed={SEED:#x} cut={cut}: the next run failed: {}",
		String::from_utf8_lossy(&output.stderr)
	);
	let result: serde_json::Value =
		serde_json::from_slice(&output.stdout).expect("one JSON object");
	assert_eq!(
		result["resumed"], true,
		"seed={SEED:#x} cut={cut}: the next run did not continue the journal"
	);
	let mut secrets = handed_over(printed);
	secrets.extend(handed_over(&output.stdout));
	assert_eq!(
		secrets.len(),
		1,
		"seed={SEED:#x} cut={cut}: the secret was not handed over once: {secrets:?}"
	);
	assert_eq!(secrets[0]["kind"], "api-key");
	assert_eq!(secrets[0]["item"], "ci");
	assert_eq!(
		secrets[0]["secret"], SECRET,
		"seed={SEED:#x} cut={cut}: a different secret was handed over"
	);
	finished_state(store, cut);
}

#[test]
fn format_1_rotation_killed_at_each_write_is_finished_once_by_the_next_run() {
	seed("upgrade rotation");
	let mut cut = 0;
	loop {
		assert!(
			cut < MAX_CUTS,
			"seed={SEED:#x} a rotation makes more storage calls than the bound"
		);
		let store = Store::new();
		let config = store.config.to_str().expect("UTF-8 path");
		let mut child = cli::spawn(&["rotate", "--all", "--yes", "--json", "--config", config]);
		drop(child.stdin.take());
		let pid = child.id() as i32;
		let temporary = store.data.clone();
		let (ready_tx, ready_rx) = mpsc::sync_channel(1);
		let tracer =
			std::thread::spawn(move || crash_trace::kill_at(pid, pid, temporary, cut, ready_tx));
		ready_rx
			.recv_timeout(DEADLINE)
			.expect("ptrace readiness; Linux ptrace permission required");
		let outcome = tracer.join().expect("tracer thread");
		// The tracer has collected the child; this releases the handle.
		let _ = child.wait();
		let mut printed = Vec::new();
		child
			.stdout
			.take()
			.expect("piped standard output")
			.read_to_end(&mut printed)
			.expect("output of the traced run");
		match outcome {
			Ok(point) => {
				eprintln!("seed={SEED:#x} cut={cut} reached {point}");
				next_run_finishes(&store, cut, &printed);
			}
			Err(error) => {
				let text = error.to_string();
				assert!(
					text.starts_with("child exited before cut"),
					"seed={SEED:#x} cut={cut}: unexpected tracer failure: {text}"
				);
				assert!(
					text.ends_with("status=0"),
					"seed={SEED:#x} cut={cut}: the run did not finish cleanly: {text}"
				);
				finished_state(&store, cut);
				break;
			}
		}
		cut += 1;
	}
	assert!(
		cut > 0,
		"seed={SEED:#x} no storage call of a rotation was reached"
	);
}

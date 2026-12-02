//! A rotation journal written by the first format, which has no step ids, is
//! continued by the current binary and stays in that format. The two files
//! under `testdata/rotate-v1` are written by hand and never generated with
//! the code under test.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FIXTURES: &str = concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/contracts/testdata/rotate-v1"
);

/// The secret the frozen `secrets.json` holds, and the digest of it the
/// frozen journal records.
const SECRET: &str = "rotation-contract-secret";
const NEW_HASH: &str = "sha256:a852e0dad72b5a9a9a4b6aba3173b9db4730776ef3677b66057068f8d7facab3";
const OLD_HASH: &str = "sha256:a780570cfa536f4e303c505297bd6570cf3c581a49d224435aa544a73253546c";

struct Server {
	_dir: tempfile::TempDir,
	config: PathBuf,
	data: PathBuf,
}

impl Server {
	/// A server with one API key, `ci`, holding `hash`.
	fn new(hash: &str) -> Self {
		let dir = tempfile::tempdir().expect("temporary server");
		let data = dir.path().canonicalize().expect("data dir");
		let config = data.join("epistle.toml");
		std::fs::write(
			&config,
			format!(
				"hostname = 'mail.example.org'\ndata_dir = {data:?}\ndomains = ['example.org']\n\n\
				 [[listeners]]\nkind = 'smtp'\naddr = '0.0.0.0'\n"
			),
		)
		.expect("write config");
		let keys = format!(
			"[[keys]]\nlabel = \"ci\"\nhash = \"{hash}\"\nscopes = [\"read\"]\ndomains = []\n"
		);
		write_private(&data.join("api_keys.toml"), keys.as_bytes());
		Server {
			_dir: dir,
			config,
			data,
		}
	}

	fn rotate_dir(&self) -> PathBuf {
		self.data.join("rotate")
	}

	/// Put the journal and secrets of a run cut short where the next run
	/// looks for them.
	fn cut_run(&self, journal: &[u8], secrets: &[u8]) {
		let dir = self.rotate_dir();
		std::fs::create_dir_all(&dir).expect("rotation directory");
		write_private(&dir.join("journal.json"), journal);
		write_private(&dir.join("secrets.json"), secrets);
	}

	fn rotate(&self) -> Output {
		Command::new(env!("CARGO_BIN_EXE_epistle"))
			.args(["rotate", "--all", "--yes", "--json", "--config"])
			.arg(&self.config)
			.env("NO_COLOR", "1")
			.output()
			.expect("run epistle")
	}

	fn key_hash(&self) -> String {
		let text = std::fs::read_to_string(self.data.join("api_keys.toml")).expect("key store");
		let table: toml::Table = text.parse().expect("key store parses");
		table["keys"][0]["hash"].as_str().expect("hash").to_string()
	}
}

fn write_private(path: &Path, bytes: &[u8]) {
	use std::os::unix::fs::PermissionsExt;
	std::fs::write(path, bytes).expect("write file");
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("mode");
}

fn frozen(name: &str) -> Vec<u8> {
	std::fs::read(Path::new(FIXTURES).join(name)).expect("frozen fixture")
}

fn stdout_json(output: &Output) -> serde_json::Value {
	assert!(
		output.status.success(),
		"{}",
		String::from_utf8_lossy(&output.stderr)
	);
	serde_json::from_slice(&output.stdout).expect("one JSON object")
}

/// The run that finished is kept as the last one, still of format 1, with
/// no ids written into it.
fn assert_last_run_is_format_1(server: &Server) {
	let text = std::fs::read_to_string(server.rotate_dir().join("last-run.json")).expect("record");
	let last: serde_json::Value = serde_json::from_str(&text).expect("record parses");
	assert_eq!(last["version"], 1);
	for step in last["steps"].as_array().expect("steps") {
		assert!(step.get("id").is_none(), "an id was written: {step}");
	}
	assert!(!server.rotate_dir().join("journal.json").exists());
	assert!(!server.rotate_dir().join("secrets.json").exists());
}

fn assert_secret_handed_over(result: &serde_json::Value) {
	assert_eq!(result["resumed"], true);
	let secrets = result["secrets"].as_array().expect("secrets");
	assert_eq!(secrets.len(), 1, "{result}");
	assert_eq!(secrets[0]["kind"], "api-key");
	assert_eq!(secrets[0]["item"], "ci");
	assert_eq!(secrets[0]["secret"], SECRET);
}

#[test]
fn a_format_1_run_is_continued_and_hands_over_its_secret() {
	let server = Server::new(OLD_HASH);
	server.cut_run(&frozen("journal.json"), &frozen("secrets.json"));
	let result = stdout_json(&server.rotate());
	assert_secret_handed_over(&result);
	assert_eq!(
		server.key_hash(),
		NEW_HASH,
		"the decided hash was not applied"
	);
	assert_last_run_is_format_1(&server);
}

#[test]
fn a_format_1_run_whose_hash_already_landed_keeps_it_and_hands_over_the_secret() {
	let server = Server::new(NEW_HASH);
	server.cut_run(&frozen("journal.json"), &frozen("secrets.json"));
	let result = stdout_json(&server.rotate());
	assert_secret_handed_over(&result);
	assert_eq!(server.key_hash(), NEW_HASH);
	assert_last_run_is_format_1(&server);
}

#[test]
fn a_format_1_run_whose_secret_names_collide_changes_nothing() {
	let server = Server::new(OLD_HASH);
	let journal = br#"{
  "version": 1,
  "scope": "all",
  "started_at": 1,
  "steps": [
    {"kind": "app-password", "item": "c", "owner": "a:b", "state": "pending"},
    {"kind": "app-password", "item": "b:c", "owner": "a", "state": "pending"}
  ],
  "notes": []
}
"#;
	server.cut_run(journal, br#"{"app-password:a:b:c":"kept"}"#);
	let read = |server: &Server| {
		[
			std::fs::read(&server.config).unwrap(),
			std::fs::read(server.data.join("api_keys.toml")).unwrap(),
			std::fs::read(server.rotate_dir().join("journal.json")).unwrap(),
			std::fs::read(server.rotate_dir().join("secrets.json")).unwrap(),
		]
	};
	let before = read(&server);
	let output = server.rotate();
	assert!(!output.status.success(), "the run went on");
	assert_eq!(read(&server), before, "the refused run changed a file");
	assert!(!server.rotate_dir().join("last-run.json").exists());
}

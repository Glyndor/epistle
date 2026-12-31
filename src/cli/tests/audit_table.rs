//! Every command that changes state where the API writes an audit line
//! installs the trail that line goes to. A new writer is a new row. What is
//! checked is the installation; `tests/cli/cli_audit.rs` reads the line.

use std::path::{Path, PathBuf};

/// The file that makes the change, and the file that installs the trail for it.
const COMMANDS: &[(&str, &str)] = &[
	("account/forward_catch_all.rs", "account/store_access.rs"),
	("account/keys.rs", "account/store_access.rs"),
	("account/two_factor.rs", "account/store_access.rs"),
	("account/actions/mod.rs", "account/store_access.rs"),
	("account/actions/sign_out.rs", "account/store_access.rs"),
	("account/switches/mod.rs", "account/store_access.rs"),
	("account/two_factor/enroll.rs", "account/store_access.rs"),
	("account/two_factor/recovery.rs", "account/store_access.rs"),
	("accounts/mod.rs", "accounts/mod.rs"),
	("antispam/reputation.rs", "antispam/reputation.rs"),
	("app/passwords/mod.rs", "app/passwords/known.rs"),
	("app/passwords/revoke.rs", "app/passwords/revoke.rs"),
	("archive/mod.rs", "archive/mod.rs"),
	(
		"rotate/run/steps/accounts.rs",
		"rotate/run/steps/accounts.rs",
	),
];

/// What a file says when it makes a change that is audited.
const WRITES: &[&str] = &[
	"api::audit::",
	"audit_log::keep(",
	"managed::commit",
	"managed::reset(",
	"reset_credentials(",
	"store.set_shared(",
	"store.set_resource(",
	"import_password_hashes_if(",
];

/// The production sources of the commands. The server installs its own trail
/// at start, and `audit` only reads it.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
	for entry in std::fs::read_dir(dir).expect("read") {
		let path = entry.expect("entry").path();
		let name = path
			.file_name()
			.and_then(|name| name.to_str())
			.unwrap_or("");
		if path.is_dir() {
			if !["tests", "serve", "audit"].contains(&name) {
				sources(&path, found);
			}
		} else if name.ends_with(".rs") && name != "tests.rs" {
			found.push(path);
		}
	}
}

#[test]
fn every_command_that_writes_an_audit_line_installs_the_trail() {
	let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli");
	for (writer, installer) in COMMANDS {
		let text = std::fs::read_to_string(cli.join(installer)).expect(installer);
		assert!(
			text.contains("trail::open(") || text.contains("trail::install"),
			"{writer}: {installer} installs no audit trail"
		);
	}
	let mut found = Vec::new();
	sources(&cli, &mut found);
	for path in found {
		let text = std::fs::read_to_string(&path).expect("source");
		if !WRITES.iter().any(|sign| text.contains(sign)) {
			continue;
		}
		let name = path.strip_prefix(&cli).expect("under src/cli");
		assert!(
			COMMANDS.iter().any(|(writer, _)| Path::new(writer) == name),
			"{} makes an audited change and has no row",
			name.display()
		);
	}
}

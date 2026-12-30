//! `epistle antispam --dry-run reputation reset` reports and writes nothing.

use std::process::ExitCode;

use super::super::reputation::{self, ReputationAction};

/// A configuration with a `[database]` that points at a port nothing listens
/// on: a dry run that connected would fail, so success proves it did not.
fn config() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("config dir");
	let data = dir.path().canonicalize().expect("canonical dir");
	std::fs::write(
		dir.path().join("config.toml"),
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n\n[database]\nurl = \"postgres://epistle@127.0.0.1:1/epistle\"\ntls = \"insecure\"\n",
			data.to_string_lossy()
		),
	)
	.expect("write config");
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(
		dir.path().join("config.toml"),
		std::fs::Permissions::from_mode(0o600),
	)
	.expect("owner-only config");
	dir
}

#[test]
fn a_dry_run_of_a_reputation_reset_removes_nothing_and_says_so() {
	let dir = config();
	let mut out = Vec::new();
	let result = reputation::execute(
		&dir.path().join("config.toml"),
		ReputationAction::Reset {
			key: "bad.example.net".to_string(),
		},
		(true, false),
		&mut out,
	);
	assert!(
		matches!(result, Ok(code) if code == ExitCode::SUCCESS),
		"a dry run must succeed without a database connection: {result:?}"
	);
	let text = String::from_utf8(out).expect("utf-8");
	assert!(text.contains("dry run"), "{text}");
	assert!(text.contains("bad.example.net"), "{text}");
	assert!(text.contains("nothing was removed"), "{text}");
}

//! A change of the hosted names or aliases says, on a split stack, that the
//! certificates container learns it at the next `stack update`. A change that
//! leaves the names and aliases as they were says nothing about it.

use super::*;
use crate::config::Config;
use crate::domain::state::{Change, StoredRole};

/// A configuration hosting `example.org`, in a directory of its own.
fn fixture() -> (tempfile::TempDir, Config) {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let path = data_dir.join("mail.toml");
	std::fs::write(
		&path,
		format!(
			"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n",
			data_dir.display()
		),
	)
	.expect("config");
	std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("mode");
	let config = Config::load(&path).expect("the configuration loads");
	(dir, config)
}

/// A compose file that runs the certificates container, or one that does not.
fn stack(config: &Config, split: bool) {
	let text = if split {
		r#"{"services":{"mail":{},"certs":{}}}"#
	} else {
		r#"{"services":{"mail":{}}}"#
	};
	let dir = config.data_dir.join("compose");
	std::fs::create_dir_all(&dir).expect("compose dir");
	std::fs::write(dir.join("compose.yaml"), text).expect("compose file");
}

/// The status lines a commit of `change` prints, under `commit`.
fn status_of(config: &Config, change: &Change, commit: Commit) -> String {
	let mut out = Vec::new();
	let mut status = Vec::new();
	let mode = Mode {
		dry_run: false,
		json: false,
	};
	let _committed =
		commit_state(config, change, commit, mode, &mut out, &mut status).expect("commit");
	String::from_utf8(status).expect("utf-8")
}

fn alias_add() -> (Change, Commit<'static>) {
	(
		Change::AliasAdd {
			alias: "alias.example".to_string(),
			target: "example.org".to_string(),
		},
		alias_commit("alias.example", "added"),
	)
}

#[test]
fn an_alias_added_on_a_split_stack_says_when_the_container_learns_it() {
	let (_dir, config) = fixture();
	stack(&config, true);
	let (change, commit) = alias_add();
	let status = status_of(&config, &change, commit);
	assert!(
		status.contains("domain alias alias.example added."),
		"{status}"
	);
	assert!(
		status
			.contains("the certificates container learns this at the next `epistle stack update`"),
		"{status}"
	);
}

#[test]
fn an_alias_added_without_the_certificates_container_says_nothing_about_it() {
	let (_dir, config) = fixture();
	stack(&config, false);
	let (change, commit) = alias_add();
	let status = status_of(&config, &change, commit);
	assert!(status.contains("added."), "{status}");
	assert!(!status.contains("stack update"), "{status}");
}

#[test]
fn a_role_change_on_a_split_stack_says_nothing_about_the_container() {
	let (_dir, config) = fixture();
	stack(&config, true);
	let change = Change::SetRole {
		name: "example.org".to_string(),
		role: StoredRole::SendOnly,
	};
	let commit = Commit {
		subject: "domain example.org".to_string(),
		verb: "changed",
		already: "changed",
		action: "set",
		fields: serde_json::json!({ "domain": "example.org" }),
		records_for: None,
	};
	let status = status_of(&config, &change, commit);
	assert!(status.contains("changed."), "{status}");
	assert!(!status.contains("stack update"), "{status}");
}

/// A new hosted name changes the names and leaves the aliases as they were:
/// the line still says when the certificates container learns it.
#[test]
fn a_domain_added_on_a_split_stack_says_when_the_container_learns_it() {
	let (_dir, config) = fixture();
	stack(&config, true);
	let change = Change::Add {
		name: "new.example".to_string(),
		role: StoredRole::Full,
		dkim: None,
		srs_secret: None,
	};
	let commit = Commit {
		subject: "domain new.example".to_string(),
		verb: "added",
		already: "added",
		action: "add",
		fields: serde_json::json!({ "domain": "new.example" }),
		records_for: None,
	};
	let status = status_of(&config, &change, commit);
	assert!(status.contains("domain new.example added."), "{status}");
	assert!(
		status
			.contains("the certificates container learns this at the next `epistle stack update`"),
		"{status}"
	);
}

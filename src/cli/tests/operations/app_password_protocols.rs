//! `epistle app-password create --protocols` and `set`: what is stored, what
//! is listed and what is refused.

use std::process::ExitCode;

use clap::Parser;

use crate::cli::app::passwords::{AppPasswordCli, run};
use crate::cli::{Cli, Command};
use crate::config::{Config, Protocol};
use crate::directory_store::{AccountStore, AppPasswordStore, DynamicAccount};

fn world(data_dir: &std::path::Path) -> Config {
	AccountStore::open(
		data_dir,
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store")
	.add(DynamicAccount {
		name: "bob".to_string(),
		addresses: vec!["bob@example.org".to_string()],
		password_hash: crate::smtp::auth::tests::base::hash(
			crate::test_support::fixtures::password(),
		),
		..DynamicAccount::default()
	})
	.expect("add bob");
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {data_dir:?}\ndomains = [\"example.org\"]\n"
	))
	.expect("config")
}

fn action(args: &[&str]) -> AppPasswordCli {
	let line = ["epistle", "app-password"]
		.into_iter()
		.chain(args.iter().copied());
	match Cli::try_parse_from(line).expect("parses").command {
		Command::AppPassword { action, .. } => action,
		other => panic!("expected Command::AppPassword, got {other:?}"),
	}
}

fn done(config: &Config, args: &[&str]) -> (ExitCode, String) {
	let mut out = Vec::new();
	let code = run(config, action(args), false, &mut out);
	(code, String::from_utf8(out).expect("utf8"))
}

fn stored(data_dir: &std::path::Path) -> Option<Vec<Protocol>> {
	AppPasswordStore::open(data_dir)
		.expect("open")
		.for_account("bob")[0]
		.protocols
		.clone()
}

#[test]
fn create_and_set_store_the_protocols_and_list_shows_them() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = world(dir.path());
	let (code, _) = done(
		&config,
		&["create", "bob", "printer", "--protocols", "send-only"],
	);
	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(
		stored(dir.path()),
		Some(vec![
			Protocol::Smtp,
			Protocol::Submission,
			Protocol::Submissions
		])
	);

	let (code, _) = done(&config, &["set", "bob", "printer", "--protocols", "imaps"]);
	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(stored(dir.path()), Some(vec![Protocol::Imaps]));
	let (_, listed) = done(&config, &["list"]);
	assert!(listed.contains("\tprotocols=imaps\t"), "{listed}");
	assert!(listed.contains("\tlast_used=never"), "{listed}");
	assert!(!listed.contains("created=unknown"), "{listed}");

	let (code, _) = done(&config, &["set", "bob", "printer", "--protocols", "all"]);
	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(stored(dir.path()), None);
}

#[test]
fn an_unknown_protocol_or_an_empty_list_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = world(dir.path());
	let (code, _) = done(&config, &["create", "bob", "printer", "--protocols", "fax"]);
	assert_eq!(code, ExitCode::from(2));
	assert!(
		AppPasswordStore::open(dir.path())
			.expect("open")
			.for_account("bob")
			.is_empty()
	);
	let (code, _) = done(&config, &["create", "bob", "printer"]);
	assert_eq!(code, ExitCode::SUCCESS);
	for list in ["", "api,send-only"] {
		let (code, _) = done(&config, &["set", "bob", "printer", "--protocols", list]);
		assert_eq!(code, ExitCode::from(2), "{list:?}");
	}
	assert_eq!(stored(dir.path()), None);
}

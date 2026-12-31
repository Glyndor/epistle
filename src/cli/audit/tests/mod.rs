//! `epistle audit list` over a log written to a temporary data directory.

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use serde_json::{Value, json};

use super::{AuditCli, ListArgs, run};
use crate::config::Config;
use crate::storage::audit_log::AuditLog;
use crate::storage::delivery_log::now_epoch;

fn config(data_dir: &Path, keep_days: u32) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {data_dir:?}\n\
		 domains = ['example.org']\n[audit]\nkeep_days = {keep_days}\n"
	))
	.expect("config")
}

fn listed(config: &Config, args: ListArgs, json: bool) -> (ExitCode, String) {
	let mut out = Vec::new();
	let code = run(config, AuditCli::List(args), json, &mut out);
	(code, String::from_utf8(out).expect("utf-8"))
}

#[test]
fn the_command_lists_the_events_the_filters_keep() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = AuditLog::new(dir.path());
	for (event, key) in [("key.created", "ci"), ("key.revoked", "other")] {
		log.append(now_epoch(), event, &[("key", json!(key))])
			.expect("append");
	}
	let config = config(dir.path(), 30);

	let (code, out) = listed(&config, ListArgs::default(), true);
	assert_eq!(code, ExitCode::SUCCESS);
	let events: Value = serde_json::from_str(&out).expect("json");
	assert_eq!(events[0]["event"], "key.revoked");
	assert_eq!(events[1]["event"], "key.created");

	let args = ListArgs {
		key: Some("ci".to_string()),
		..ListArgs::default()
	};
	let (code, out) = listed(&config, args, false);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(
		out.contains("key.created") && !out.contains("key.revoked"),
		"{out}"
	);

	let args = ListArgs {
		from: Some("soon".to_string()),
		..ListArgs::default()
	};
	assert_ne!(listed(&config, args, false).0, ExitCode::SUCCESS);
}

#[test]
fn a_log_that_is_not_kept_lists_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	AuditLog::new(dir.path())
		.append(now_epoch(), "key.created", &[])
		.expect("append");
	let (code, out) = listed(&config(dir.path(), 0), ListArgs::default(), true);
	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(out.trim(), "[]");
}

#[test]
fn audit_list_takes_its_filters_and_json() {
	let parsed = crate::cli::Cli::try_parse_from([
		"epistle",
		"audit",
		"list",
		"--event",
		"key.created",
		"--account",
		"alice",
		"--domain",
		"example.org",
		"--from",
		"2026-03-10",
		"--to",
		"2026-03-11",
		"--limit",
		"5",
		"--json",
	]);
	assert!(parsed.is_ok(), "{:?}", parsed.err());
}

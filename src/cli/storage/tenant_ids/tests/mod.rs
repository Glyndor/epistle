//! `storage tenant-ids rename`: what it checks in `mail.toml`, what it writes.

use super::*;

const OLD: &str = "[[tenant]]\nname = 'acme'\ndomains = ['a.example']\n";
const NEW: &str = "[[tenant]]\nname = 'acme-corp'\ndomains = ['a.example']\n";

fn config(dir: &Path, tenants: &str) -> Config {
	let text = format!(
		"hostname = 'mail.example.org'\ndata_dir = {dir:?}\ndomains = ['a.example', 'b.example']\n{tenants}"
	);
	Config::parse_text(&text, Path::new("mail.toml")).expect("config")
}

/// A data directory where the server started once with the tenant `acme`.
fn started() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	TenantIds::assign(dir.path(), &config(dir.path(), OLD).tenants).expect("assign");
	dir
}

fn call(config: &Config, dry_run: bool, json: bool) -> (ExitCode, String, String) {
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let code = rename(
		config,
		"acme",
		"acme-corp",
		dry_run,
		json,
		&mut out,
		&mut status,
	);
	(
		code,
		String::from_utf8(out).expect("utf8"),
		String::from_utf8(status).expect("utf8"),
	)
}

#[test]
fn a_rename_keeps_the_identifier_the_server_gave() {
	let dir = started();
	let before = TenantIds::resolve(dir.path(), &config(dir.path(), OLD).tenants).at(0);
	let new = config(dir.path(), NEW);
	let (code, out, _) = call(&new, false, false);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(out.contains(&before.to_string()), "{out}");
	let (ids, done) = TenantIds::assign(dir.path(), &new.tenants).expect("assign");
	assert!(!done.changed());
	assert_eq!(ids.at(0), before);
}

#[test]
fn the_json_answer_names_the_identifier() {
	let dir = started();
	let (code, out, _) = call(&config(dir.path(), NEW), false, true);
	assert_eq!(code, ExitCode::SUCCESS);
	let value: serde_json::Value = serde_json::from_str(&out).expect("json");
	assert_eq!(value["from"], "acme");
	assert_eq!(value["to"], "acme-corp");
	assert_eq!(value["dry_run"], false);
	assert!(value["id"].as_str().is_some_and(|id| id.len() == 36));
}

#[test]
fn a_dry_run_writes_nothing() {
	let dir = started();
	let new = config(dir.path(), NEW);
	let (code, out, _) = call(&new, true, false);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(out.starts_with("would rename"), "{out}");
	let (_, done) = TenantIds::assign(dir.path(), &new.tenants).expect("assign");
	assert_eq!(
		(done.created, done.retired),
		(1, 1),
		"the name was not renamed"
	);
}

#[test]
fn it_refuses_when_mail_toml_does_not_have_the_new_name_yet() {
	let dir = started();
	let (code, _, status) = call(&config(dir.path(), ""), false, false);
	assert_eq!(code, ExitCode::FAILURE);
	assert!(
		status.contains("no [[tenant]] named \"acme-corp\""),
		"{status}"
	);
}

#[test]
fn it_refuses_when_mail_toml_still_has_the_old_name() {
	let dir = started();
	let both = format!("{OLD}[[tenant]]\nname = 'acme-corp'\ndomains = ['b.example']\n");
	let (code, _, status) = call(&config(dir.path(), &both), false, false);
	assert_eq!(code, ExitCode::FAILURE);
	assert!(
		status.contains("still has a [[tenant]] named \"acme\""),
		"{status}"
	);
}

#[test]
fn it_refuses_when_the_server_already_started_with_the_new_name() {
	let dir = started();
	let new = config(dir.path(), NEW);
	TenantIds::assign(dir.path(), &new.tenants).expect("assign");
	let (code, _, status) = call(&new, false, false);
	assert_eq!(code, ExitCode::FAILURE);
	assert!(status.contains("already holds an identifier"), "{status}");
}

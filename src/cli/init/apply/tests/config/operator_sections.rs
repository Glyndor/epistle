//! The `[tls]`, `[dkim]` and `[acme]` sections `init` writes and the operator
//! also sets. A re-run keeps the values the operator set, adds what only
//! `init` writes, drops the ACME names of a domain no longer hosted, and moves
//! the key files `init` wrote when `data_dir` changes.

use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use super::super::helpers::answers::answers_minimal;
use super::*;
use crate::cli::init::answers::AcmeAnswers;

fn desired_for(answers: &Answers) -> toml::Value {
	desired_in(answers, Path::new("/var/lib/epistle/keys"))
}

fn desired_in(answers: &Answers, keys: &Path) -> toml::Value {
	let mail_addr: IpAddr = Ipv6Addr::UNSPECIFIED.into();
	let desired = apply_config::build_config(
		answers,
		mail_addr,
		Some(&keys.join("s1.pem")),
		None,
		&keys.join("cert.pem"),
		&keys.join("key.pem"),
	)
	.expect("build_config");
	toml::from_str(&toml::to_string(&desired).expect("serialise")).expect("parse")
}

fn answers_with_acme() -> Answers {
	let mut answers = answers_minimal();
	answers.acme = Some(AcmeAnswers {
		enabled: Some(true),
		contact: None,
	});
	answers
}

fn string_at<'a>(value: &'a toml::Value, table: &str, key: &str) -> Option<&'a str> {
	value
		.get(table)
		.and_then(|section| section.get(key))
		.and_then(toml::Value::as_str)
}

#[test]
fn a_rerun_keeps_the_tls_paths_and_the_client_ca_the_operator_set() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\n\n[tls]\ncert_file = \"/etc/ssl/mail.pem\"\n\
		 key_file = \"/etc/ssl/mail.key\"\nclient_ca = \"/etc/ssl/clients.pem\"\n",
	)
	.expect("existing");
	let merged = apply_config::reconcile(existing, desired_for(&answers_minimal()), false);
	assert_eq!(
		string_at(&merged, "tls", "cert_file"),
		Some("/etc/ssl/mail.pem"),
		"{merged}"
	);
	assert_eq!(
		string_at(&merged, "tls", "key_file"),
		Some("/etc/ssl/mail.key"),
		"{merged}"
	);
	assert_eq!(
		string_at(&merged, "tls", "client_ca"),
		Some("/etc/ssl/clients.pem"),
		"client certificate authentication must stay on: {merged}"
	);
}

#[test]
fn a_rerun_keeps_the_dkim_selector_and_key_the_operator_set() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\n\n[dkim]\nselector = \"mail2024\"\n\
		 key_file = \"/etc/ssl/dkim.pem\"\n",
	)
	.expect("existing");
	let merged = apply_config::reconcile(existing, desired_for(&answers_minimal()), false);
	assert_eq!(
		string_at(&merged, "dkim", "selector"),
		Some("mail2024"),
		"{merged}"
	);
	assert_eq!(
		string_at(&merged, "dkim", "key_file"),
		Some("/etc/ssl/dkim.pem"),
		"{merged}"
	);
}

#[test]
fn a_rerun_keeps_the_acme_directory_contacts_and_renewal_window_the_operator_set() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\n\n[acme]\n\
		 directory_url = \"https://acme.staging.example/directory\"\n\
		 contacts = [\"mailto:ops@example.net\"]\nrenew_before_days = 10\n\
		 challenge = \"http-01\"\n",
	)
	.expect("existing");
	let merged = apply_config::reconcile(existing, desired_for(&answers_with_acme()), false);
	assert_eq!(
		string_at(&merged, "acme", "directory_url"),
		Some("https://acme.staging.example/directory"),
		"{merged}"
	);
	let acme = merged.get("acme").expect("[acme]");
	assert_eq!(
		acme.get("contacts")
			.and_then(toml::Value::as_array)
			.and_then(|contacts| contacts.first())
			.and_then(toml::Value::as_str),
		Some("mailto:ops@example.net"),
		"{merged}"
	);
	assert_eq!(
		acme.get("renew_before_days")
			.and_then(toml::Value::as_integer),
		Some(10),
		"{merged}"
	);
	assert_eq!(
		string_at(&merged, "acme", "challenge"),
		Some("http-01"),
		"{merged}"
	);
}

#[test]
fn a_rerun_adds_the_names_init_asks_for_to_the_acme_list_and_keeps_the_operators() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\n\n[acme]\n\
		 domains = [\"mail.example.org\", \"example.org\"]\n",
	)
	.expect("existing");
	let merged = apply_config::reconcile(existing, desired_for(&answers_with_acme()), false);
	let domains: Vec<&str> = merged
		.get("acme")
		.and_then(|acme| acme.get("domains"))
		.and_then(toml::Value::as_array)
		.expect("[acme] domains")
		.iter()
		.filter_map(toml::Value::as_str)
		.collect();
	assert!(
		domains.contains(&"example.org"),
		"the operator's name for a hosted domain must survive: {domains:?}"
	);
	assert!(
		domains.contains(&"autoconfig.example.org"),
		"the name init asks for must be added: {domains:?}"
	);
	assert_eq!(
		domains
			.iter()
			.filter(|name| **name == "mail.example.org")
			.count(),
		1,
		"a name in both lists is listed once: {domains:?}"
	);
}

#[test]
fn a_rerun_keeps_the_dkim_key_of_a_hosted_domain_and_drops_one_no_longer_hosted() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\n\n[dkim]\nselector = \"s1\"\n\
		 key_file = \"/var/lib/epistle/keys/s1.pem\"\n\n\
		 [[dkim.domain]]\nname = \"example.org\"\nselector = \"mail\"\n\
		 key_file = \"/var/lib/epistle/keys/example.org.pem\"\n\n\
		 [[dkim.domain]]\nname = \"gone.example\"\nselector = \"s1\"\n\
		 key_file = \"/var/lib/epistle/keys/gone.pem\"\n",
	)
	.expect("existing");
	let merged = apply_config::reconcile(existing, desired_for(&answers_minimal()), false);
	let names: Vec<&str> = merged
		.get("dkim")
		.and_then(|dkim| dkim.get("domain"))
		.and_then(toml::Value::as_array)
		.expect("[[dkim.domain]]")
		.iter()
		.filter_map(|entry| entry.get("name").and_then(toml::Value::as_str))
		.collect();
	assert_eq!(names, vec!["example.org"], "{merged}");
}

#[test]
fn a_second_rerun_on_the_merged_sections_changes_nothing() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\n\n[tls]\ncert_file = \"/etc/ssl/mail.pem\"\n\
		 key_file = \"/etc/ssl/mail.key\"\n\n[acme]\n\
		 domains = [\"mail.example.org\", \"mta-sts.example.net\"]\n",
	)
	.expect("existing");
	let desired = desired_for(&answers_with_acme());
	let merged = apply_config::reconcile(existing, desired.clone(), false);
	assert_eq!(
		apply_config::reconcile(merged.clone(), desired, false),
		merged
	);
}

#[test]
fn a_rerun_that_drops_a_domain_drops_its_acme_names_and_the_config_still_loads() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\ndomains = [\"example.org\", \"old.example\"]\n\n[acme]\n\
		 domains = [\"mail.example.org\", \"autoconfig.old.example\", \"mta-sts.old.example\"]\n",
	)
	.expect("existing");
	let merged = apply_config::reconcile(existing, desired_for(&answers_with_acme()), false);
	let domains: Vec<&str> = merged
		.get("acme")
		.and_then(|acme| acme.get("domains"))
		.and_then(toml::Value::as_array)
		.expect("[acme] domains")
		.iter()
		.filter_map(toml::Value::as_str)
		.collect();
	assert!(
		!domains.iter().any(|name| name.ends_with("old.example")),
		"the names of the dropped domain must go: {domains:?}"
	);
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("mail.toml");
	std::fs::write(&path, toml::to_string(&merged).expect("serialise")).expect("write");
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	}
	crate::config::Config::load(&path).expect("the merged configuration must load");
}

#[test]
fn a_rerun_that_moves_data_dir_moves_the_key_paths_init_wrote() {
	let existing: toml::Value = toml::from_str(
		"hostname = \"mail.example.org\"\ndata_dir = \"/old\"\n\n[tls]\n\
		 cert_file = \"/old/keys/cert.pem\"\nkey_file = \"/old/keys/key.pem\"\n\n[dkim]\n\
		 selector = \"s1\"\nkey_file = \"/old/keys/s1.pem\"\n",
	)
	.expect("existing");
	let mut answers = answers_minimal();
	answers.data_dir = PathBuf::from("/new");
	let desired = desired_in(&answers, Path::new("/new/keys"));
	let merged = apply_config::reconcile(existing, desired, false);
	assert_eq!(
		string_at(&merged, "tls", "cert_file"),
		Some("/new/keys/cert.pem"),
		"{merged}"
	);
	assert_eq!(
		string_at(&merged, "tls", "key_file"),
		Some("/new/keys/key.pem"),
		"{merged}"
	);
	assert_eq!(
		string_at(&merged, "dkim", "key_file"),
		Some("/new/keys/s1.pem"),
		"{merged}"
	);
}

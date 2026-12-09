//! `epistle account forward add|remove` through `Cli::run`, checking what
//! the dynamic store and the rebuilt directory hold afterwards.

use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
use crate::config::Config;
use crate::directory_store::{AccountStore, DynamicAccount};

const WITH_SRS: &str = "srs_secret = \"a shared srs secret\"\n";

/// A `[[srs_domain]]` entry for a domain that is not the account's own.
/// The secret is long enough for the loader to take it.
const SRS_DOMAIN_OTHER: &str =
	"[[srs_domain]]\nname = \"other.example\"\nsecret = \"a secret of its own for other\"\n";

/// A `[[srs_domain]]` entry for the account's own domain.
const SRS_DOMAIN_MAIL: &str =
	"[[srs_domain]]\nname = \"mail.example\"\nsecret = \"a secret of its own for mail\"\n";

/// A `[[srs_domain]]` entry for `a.example`.
const SRS_DOMAIN_A: &str =
	"[[srs_domain]]\nname = \"a.example\"\nsecret = \"a secret of its own for a\"\n";

/// A `[[srs_domain]]` entry for `b.example`, with a secret of its own.
const SRS_DOMAIN_B: &str =
	"[[srs_domain]]\nname = \"b.example\"\nsecret = \"a secret of its own for b\"\n";

/// The domains the setup of the plain account serves.
const EXAMPLE_DOMAINS: &[&str] = &["example.org"];

/// The domains the SRS setups serve: the account's own domain and the one
/// the entry of the other domain names.
const MAIL_DOMAINS: &[&str] = &["mail.example", "other.example"];

/// The domains the two-address setups serve.
const TWO_DOMAINS: &[&str] = &["a.example", "b.example"];

/// A data dir with dynamic `bob`, and a config serving `example.org`
/// with `extra` appended to its top-level keys.
fn setup(extra: &str) -> (tempfile::TempDir, tempfile::NamedTempFile) {
	setup_for(EXAMPLE_DOMAINS, &["bob@example.org"], extra)
}

/// A data dir with dynamic `bob` at `addresses`, and a config serving
/// `domains` with `extra` appended to its top-level keys.
fn setup_for(
	domains: &[&str],
	addresses: &[&str],
	extra: &str,
) -> (tempfile::TempDir, tempfile::NamedTempFile) {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut file = tempfile::NamedTempFile::new().expect("config file");
	use std::io::Write as _;
	write!(
		file,
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = {:?}\n{extra}",
		dir.path(),
		domains
	)
	.expect("write config");
	open_store(dir.path(), domains)
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: addresses
				.iter()
				.map(|address| address.to_string())
				.collect(),
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::smtp::auth::tests::base::fixture_password(),
			),
			..DynamicAccount::default()
		})
		.expect("add bob");
	(dir, file)
}

fn open_store(data_dir: &std::path::Path, domains: &[&str]) -> AccountStore {
	AccountStore::open(
		data_dir,
		domains.iter().map(|domain| domain.to_string()).collect(),
		Default::default(),
		Vec::new(),
	)
	.expect("open store")
}

fn forward(config: &tempfile::NamedTempFile, verb: &str, address: &str) -> ExitCode {
	Cli::try_parse_from([
		"epistle",
		"account",
		"--config",
		config.path().to_str().expect("utf8 path"),
		"forward",
		verb,
		"bob",
		address,
	])
	.expect("parses")
	.run()
}

/// The forward targets the directory hands delivery for bob.
fn delivered_forwards(data_dir: &std::path::Path, domains: &[&str]) -> Vec<String> {
	let store = open_store(data_dir, domains);
	let directory = store.handle().current();
	directory
		.forwards("bob")
		.map(|(targets, _)| targets.to_vec())
		.unwrap_or_default()
}

#[test]
fn forward_add_reaches_the_directory_delivery_reads() {
	let (dir, config) = setup(WITH_SRS);
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert_eq!(
		delivered_forwards(dir.path(), EXAMPLE_DOMAINS),
		vec!["out@example.com"]
	);
	assert_eq!(
		forward(&config, "remove", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert!(delivered_forwards(dir.path(), EXAMPLE_DOMAINS).is_empty());
}

#[test]
fn forward_add_without_srs_secret_is_refused() {
	let (dir, config) = setup("");
	assert_ne!(
		forward(&config, "add", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert!(
		open_store(dir.path(), EXAMPLE_DOMAINS)
			.forwards("bob")
			.is_empty()
	);
}

#[test]
fn forward_add_to_the_account_itself_is_refused() {
	let (dir, config) = setup(WITH_SRS);
	assert_ne!(
		forward(&config, "add", "BOB@example.org"),
		ExitCode::SUCCESS
	);
	assert!(
		open_store(dir.path(), EXAMPLE_DOMAINS)
			.forwards("bob")
			.is_empty()
	);
}

#[test]
fn forward_add_of_an_invalid_address_is_refused() {
	let (dir, config) = setup(WITH_SRS);
	assert_ne!(forward(&config, "add", "not an address"), ExitCode::SUCCESS);
	assert!(
		open_store(dir.path(), EXAMPLE_DOMAINS)
			.forwards("bob")
			.is_empty()
	);
}

/// A secret of its own for one domain does not sign the mail of another:
/// the copy forwarded by `bob@mail.example` would keep the original
/// sender, so the forward is refused and the operator is told which
/// domain needs a secret.
#[test]
fn forward_add_is_refused_when_the_account_domain_has_no_srs_secret() {
	let (dir, config) = setup_for(MAIL_DOMAINS, &["bob@mail.example"], SRS_DOMAIN_OTHER);
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::from(3),
		"a domain with a secret of its own does not cover another domain"
	);
	assert!(
		open_store(dir.path(), MAIL_DOMAINS)
			.forwards("bob")
			.is_empty()
	);
	// The sentence the refusal carries names the domain without a secret.
	let loaded = Config::load(config.path()).expect("config loads");
	let reason = loaded
		.srs_forward_refusal("mail.example")
		.expect("mail.example has no secret of its own");
	assert!(reason.contains("mail.example"), "{reason}");
	assert!(reason.contains("[[srs_domain]]"), "{reason}");
	assert!(loaded.srs_usable_for("other.example"), "{reason}");
	assert!(!loaded.srs_usable_for("mail.example"), "{reason}");
}

/// The server-wide secret signs every domain, so the forward of an
/// account whose domain has no entry of its own is accepted.
#[test]
fn forward_add_is_accepted_with_the_server_wide_secret() {
	let (dir, config) = setup_for(MAIL_DOMAINS, &["bob@mail.example"], WITH_SRS);
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert_eq!(
		delivered_forwards(dir.path(), MAIL_DOMAINS),
		vec!["out@example.com"]
	);
	let loaded = Config::load(config.path()).expect("config loads");
	assert!(
		loaded.srs_usable_for("mail.example"),
		"the server-wide secret signs every domain"
	);
}

/// A domain's entry is found without regard to case, so the forward of an
/// account whose address was written with another case is accepted.
#[test]
fn forward_add_is_accepted_when_the_domain_entry_differs_in_case() {
	let (dir, config) = setup_for(&["mail.example"], &["Bob@Mail.Example"], SRS_DOMAIN_MAIL);
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert_eq!(
		delivered_forwards(dir.path(), &["mail.example"]),
		vec!["out@example.com"]
	);
	let loaded = Config::load(config.path()).expect("config loads");
	assert!(
		loaded.srs_usable_for("Mail.Example"),
		"the entry is found without regard to case"
	);
}

/// A catch-all domain of the account needs a secret of its own too: the
/// mail delivered to an unknown local user of that domain forwards with
/// that domain as the domain of the rewritten sender, so a catch-all
/// without a secret is refused like an uncovered address domain.
#[test]
fn forward_add_refuses_uncovered_catch_all() {
	let (dir, config) = setup_for(MAIL_DOMAINS, &["bob@mail.example"], SRS_DOMAIN_MAIL);
	open_store(dir.path(), MAIL_DOMAINS)
		.add_catch_all("bob", "other.example")
		.expect("bob catches all of other.example");
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::from(3),
		"a catch-all domain without a secret of its own is not covered"
	);
	assert!(
		open_store(dir.path(), MAIL_DOMAINS)
			.forwards("bob")
			.is_empty()
	);
}

/// Every domain the account receives mail for is checked, not only the
/// first one: a secret for `a.example` does not sign the mail forwarded
/// from `b.example`.
#[test]
fn forward_add_checks_every_address_domain() {
	let (dir, config) = setup_for(
		TWO_DOMAINS,
		&["bob@a.example", "bob@b.example"],
		SRS_DOMAIN_A,
	);
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::from(3),
		"the second domain of the account has no secret of its own"
	);
	assert!(
		open_store(dir.path(), TWO_DOMAINS)
			.forwards("bob")
			.is_empty()
	);
}

/// Every domain of the account covered, catch-all included, forwards.
#[test]
fn forward_add_accepts_all_domains_covered() {
	let (dir, config) = setup_for(
		TWO_DOMAINS,
		&["bob@a.example", "bob@b.example"],
		&format!("{SRS_DOMAIN_A}{SRS_DOMAIN_B}"),
	);
	open_store(dir.path(), TWO_DOMAINS)
		.add_catch_all("bob", "a.example")
		.expect("bob catches all of a.example");
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert_eq!(
		delivered_forwards(dir.path(), TWO_DOMAINS),
		vec!["out@example.com"]
	);
}

/// The server-wide secret signs every domain, so a forward of an account
/// whose domains have no entry of their own is accepted.
#[test]
fn forward_add_accepted_with_a_global_secret() {
	let (dir, config) = setup_for(TWO_DOMAINS, &["bob@a.example", "bob@b.example"], WITH_SRS);
	assert_eq!(
		forward(&config, "add", "out@example.com"),
		ExitCode::SUCCESS
	);
	assert_eq!(
		delivered_forwards(dir.path(), TWO_DOMAINS),
		vec!["out@example.com"]
	);
}

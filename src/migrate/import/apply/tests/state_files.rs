//! An import into a data directory whose state files exist adds its domains
//! and aliases to those files, which is where a started server reads them,
//! and it leaves out the members that cannot receive mail here.

use super::*;
use crate::migrate::import::Alias;
use crate::migrate::import::apply::tests::base::{epistle, mox_plan, single_domain};

#[test]
fn domains_and_aliases_are_added_to_the_state_files_when_they_exist() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config_file = epistle(dir.path(), "");
	let text = std::fs::read_to_string(&config_file).expect("read");
	std::fs::write(
		&config_file,
		text.replace("domains = []", "domains = [\"old.example\"]"),
	)
	.expect("write");
	let seeded = Config::load(&config_file).expect("load");
	crate::domain::state::edit::seed(&seeded).expect("domains.toml");
	crate::aliases::edit::seed(&seeded).expect("address-aliases.toml");

	let (mut plan, _) = mox_plan(dir.path());
	single_domain(&mut plan);
	let prepared = prepare(&plan, &config_file, false).expect("prepare");
	let outcome = apply(&plan, prepared, &Passwords::Reset).expect("apply");
	assert_eq!(outcome.domains_added, ["example.com"]);
	assert_eq!(outcome.accounts_added, ["alice", "bob"]);
	assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);

	let config = Config::load(&config_file).expect("reload");
	assert!(
		config.domains.iter().any(|d| d == "example.com"),
		"{:?}",
		config.domains
	);
	assert!(config.domains.iter().any(|d| d == "old.example"));
	let alias = config
		.alias
		.iter()
		.find(|a| a.address == "team@example.com")
		.expect("the imported alias is live");
	assert_eq!(alias.members, ["alice@example.com", "bob@example.com"]);
	let store = open_store(&config, &config.domains).expect("store");
	store.dynamic("alice").expect("alice is in accounts.toml");
	store.dynamic("bob").expect("bob is in accounts.toml");
}

#[test]
fn a_member_that_is_not_an_account_here_is_left_out_and_an_alias_without_one_is_not_created() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config_file = epistle(dir.path(), "");
	let (mut plan, _) = mox_plan(dir.path());
	single_domain(&mut plan);
	for alias in &mut plan.aliases {
		if alias.address == "team@example.com" {
			alias.members.push("partner@gmail.com".into());
		}
	}
	plan.aliases.push(Alias {
		address: "only@example.com".into(),
		members: vec!["partner@gmail.com".into()],
		hidden: false,
	});
	let prepared = prepare(&plan, &config_file, false).expect("prepare");
	let outcome = apply(&plan, prepared, &Passwords::Reset).expect("apply");
	assert!(
		outcome
			.notes
			.iter()
			.any(|n| n.contains("partner@gmail.com") && n.contains("left out")),
		"{:?}",
		outcome.notes
	);
	assert!(
		outcome
			.failures
			.iter()
			.any(|n| n.contains("only@example.com") && n.contains("not created")),
		"{:?}",
		outcome.failures
	);
	assert_eq!(outcome.aliases_added, ["team@example.com"]);

	let config = Config::load(&config_file).expect("load");
	let team = config
		.alias
		.iter()
		.find(|a| a.address == "team@example.com")
		.expect("team");
	assert_eq!(team.members, ["alice@example.com", "bob@example.com"]);
	assert!(config.alias.iter().all(|a| a.address != "only@example.com"));
}

#[test]
fn a_dkim_block_and_two_imported_domains_with_their_own_keys_load_after_the_import() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config_file = epistle(
		dir.path(),
		"[dkim]\nselector = \"local\"\nkey_file = \"/etc/epistle/local.pem\"\n",
	);
	let text = std::fs::read_to_string(&config_file).expect("read");
	std::fs::write(
		&config_file,
		text.replace("domains = []", "domains = [\"old.example\"]"),
	)
	.expect("write");
	let seeded = Config::load(&config_file).expect("load");
	crate::domain::state::edit::seed(&seeded).expect("domains.toml");
	crate::aliases::edit::seed(&seeded).expect("address-aliases.toml");

	let (plan, _) = mox_plan(dir.path());
	let prepared = prepare(&plan, &config_file, false).expect("prepare");
	apply(&plan, prepared, &Passwords::Reset).expect("apply");

	let config = Config::load(&config_file).expect("reload");
	assert!(config.domains.iter().any(|d| d == "example.com"));
	assert!(config.domains.iter().any(|d| d == "xn--bcher-kva.example"));
	let mut overrides: Vec<&str> = config
		.dkim
		.as_ref()
		.expect("[dkim]")
		.domain
		.iter()
		.map(|entry| entry.name.as_str())
		.collect();
	overrides.sort_unstable();
	assert_eq!(overrides, ["example.com", "xn--bcher-kva.example"]);
}

/// A domain the state file holds is already configured, though the
/// configuration file does not list it: a merge keeps it, and without a merge
/// the import is refused for it.
#[test]
fn a_domain_the_state_file_holds_is_kept_when_merging() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config_file = epistle(dir.path(), "");
	let text = std::fs::read_to_string(&config_file).expect("read");
	std::fs::write(
		&config_file,
		text.replace("domains = []", "domains = [\"example.com\"]"),
	)
	.expect("write");
	let seeded = Config::load(&config_file).expect("load");
	crate::domain::state::edit::seed(&seeded).expect("domains.toml");
	let text = std::fs::read_to_string(&config_file).expect("read");
	std::fs::write(
		&config_file,
		text.replace("domains = [\"example.com\"]", "domains = [\"old.example\"]"),
	)
	.expect("write");

	let (mut plan, _) = mox_plan(dir.path());
	single_domain(&mut plan);
	let Err(ApplyError::Refused(message)) = prepare(&plan, &config_file, false) else {
		panic!("without a merge the domain is already configured");
	};
	assert!(
		message.contains("example.com is already configured"),
		"{message}"
	);

	let prepared = prepare(&plan, &config_file, true).expect("a merge keeps it");
	let outcome = apply(&plan, prepared, &Passwords::Reset).expect("apply");
	assert_eq!(outcome.domains_kept, ["example.com"]);
	assert!(
		outcome.domains_added.is_empty(),
		"{:?}",
		outcome.domains_added
	);
	assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
}

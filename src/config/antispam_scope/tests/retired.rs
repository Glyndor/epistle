//! The two lists of an account scope that the account's own lists replace:
//! they keep their effect, the file is not touched, and `config-check` names
//! the command that sets the same list.

use super::validation::load;
use crate::antispam::scopes::{Scopes, Target};

const ACCOUNT_SCOPE: &str = "[[antispam_scope]]\naccount = \"bob\"\n[antispam_scope.senders]\n\
	deny = [\"*.spam.example.net\", \"bad@example.com\"]\ndeny_recipients = [\"blocked@example.net\"]\n";

#[test]
fn an_account_scope_with_the_old_keys_is_named_with_its_replacement() {
	let config = load(ACCOUNT_SCOPE).expect("the keys are still valid");
	assert_eq!(config.retired_account_lists(), (1, 1));
	let warnings = config.retired_list_warnings();
	assert_eq!(warnings.len(), 2);
	assert!(
		warnings[0].contains("senders.deny is retired")
			&& warnings[0].contains("epistle account deny-from bob")
			&& warnings[0].contains("also refuses accounts of this server that sign in"),
		"{warnings:?}"
	);
	assert!(
		warnings[1].contains("senders.deny_recipients is retired")
			&& warnings[1].contains("epistle account deny-to bob"),
		"{warnings:?}"
	);
}

#[test]
fn the_effect_of_the_old_keys_is_kept() {
	let config = load(ACCOUNT_SCOPE).expect("the keys are still valid");
	let scopes = Scopes::from_config(&config);
	let bob = Target {
		domain: "example.org".to_string(),
		account: Some("bob".to_string()),
	};
	assert!(scopes.refuses_sender("x@a.spam.example.net", &bob));
	assert!(scopes.refuses_sender("bad@example.com", &bob));
	assert!(!scopes.refuses_sender("x@example.net", &bob));
	assert!(scopes.refuses_recipient("blocked@example.net", &bob));
}

#[test]
fn scopes_of_a_domain_a_tenant_and_the_server_are_not_retired() {
	let config = load(
		"[antispam.senders]\ndeny = [\"example.net\"]\ndeny_recipients = [\"a@example.net\"]\n\
		 [[antispam_scope]]\ndomain = \"example.org\"\n[antispam_scope.senders]\ndeny = [\"example.net\"]\n\
		 [[antispam_scope]]\ntenant = \"acme\"\n[antispam_scope.senders]\ndeny_recipients = [\"a@example.net\"]\n\
		 [[antispam_scope]]\naccount = \"carol\"\n[antispam_scope.senders]\nallow = [\"example.net\"]\n",
	)
	.expect("loads");
	assert_eq!(config.retired_account_lists(), (0, 0));
	assert!(config.retired_list_warnings().is_empty());
}

#[test]
fn a_static_account_keeps_its_keys_and_is_not_told_to_move_them() {
	let config = load(
		"[[accounts]]\nname = \"carol\"\naddresses = [\"carol@example.org\"]\n\
		 [[antispam_scope]]\naccount = \"carol\"\n[antispam_scope.senders]\n\
		 deny = [\"example.net\"]\ndeny_recipients = [\"a@example.net\"]\n",
	)
	.expect("loads");
	assert_eq!(config.retired_account_lists(), (0, 0));
	assert!(config.retired_list_warnings().is_empty());
	let scopes = Scopes::from_config(&config);
	let carol = Target {
		domain: "example.org".to_string(),
		account: Some("carol".to_string()),
	};
	assert!(
		scopes.refuses_sender("x@example.net", &carol),
		"the key still applies"
	);
}

#[test]
fn a_static_account_written_in_another_case_is_not_told_to_move() {
	let config = load(
		"[[accounts]]\nname = \"carol\"\naddresses = [\"carol@example.org\"]\n\
		 [[antispam_scope]]\naccount = \"Carol\"\n[antispam_scope.senders]\n\
		 deny = [\"example.net\"]\n",
	)
	.expect("loads");
	assert_eq!(config.retired_account_lists(), (0, 0));
	assert!(config.retired_list_warnings().is_empty());
}

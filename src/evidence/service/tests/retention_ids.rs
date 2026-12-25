//! The retention rules of the accounts that took a name from another one.

use super::base::service;
use super::*;
use crate::evidence::policy::{Mode, Policy, Rule, Scope};
use crate::evidence::record::RetentionMode;

#[test]
fn a_rule_of_another_account_of_the_same_name_does_not_apply() {
	let dir = tempfile::tempdir().expect("tempdir");
	let service = service(dir.path());
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let mut policy = Policy::default();
	policy.set(Rule {
		scope: Scope::Account("doraperson".into()),
		class: Some(MailClass::Personal),
		account_id: Some(earlier),
		mode: Mode::Full,
		days: 30,
	});
	super::super::super::policy::save(service.root(), &policy).expect("save");

	// The account the rule was written for keeps its retention.
	crate::log_id::set_for_tests("doraperson", earlier);
	let kept = service
		.retention(
			"doraperson",
			"doraperson@other.example",
			MailClass::Personal,
		)
		.expect("policy")
		.expect("the rule applies");
	assert_eq!((kept.mode, kept.days), (RetentionMode::Full, 30));

	// The account that took the name does not inherit the rule.
	crate::log_id::set_for_tests("doraperson", later);
	assert_eq!(
		service
			.retention(
				"doraperson",
				"doraperson@other.example",
				MailClass::Personal
			)
			.expect("policy"),
		None,
		"the rule of another account does not apply"
	);
}

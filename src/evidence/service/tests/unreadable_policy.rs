use super::base::{full_rule_for, service};
use super::*;
use crate::evidence::policy::{Mode, Rule, Scope};

#[test]
fn a_policy_that_reads_again_gives_its_rule_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let service = service(dir.path());
	let policy = Policy {
		rules: vec![Rule {
			scope: Scope::Account("notices".into()),
			class: Some(MailClass::Transactional),
			account_id: None,
			mode: Mode::Full,
			days: 2555,
		}],
	};
	super::super::super::policy::save(service.root(), &policy).expect("save");
	std::fs::write(service.root().join("policy.json"), "{").expect("corrupt");
	assert!(
		service
			.retention("notices", "notices@sena.example", MailClass::Transactional)
			.is_err(),
		"no lesser rule is given while the file is unreadable"
	);

	super::super::super::policy::save(service.root(), &policy).expect("repair");

	let kept = service
		.retention("notices", "notices@sena.example", MailClass::Transactional)
		.expect("policy")
		.expect("kept");
	assert_eq!((kept.mode, kept.days), (RetentionMode::Full, 2555));
	assert!(service.policy_error().is_none(), "the failure is cleared");
}

#[test]
fn when_the_policy_cannot_be_read_the_rule_of_an_account_is_not_applied_to_whoever_holds_the_name()
{
	let dir = tempfile::tempdir().expect("tempdir");
	let service = service(dir.path());
	let mut policy = full_rule_for("dora");
	policy.set(Rule {
		scope: Scope::Tenant("sena".into()),
		class: Some(MailClass::Personal),
		account_id: None,
		mode: Mode::Metadata,
		days: 90,
	});
	super::super::super::policy::save(service.root(), &policy).expect("save");
	assert!(
		service
			.retention("dora", "dora@sena.example", MailClass::Personal)
			.expect("policy")
			.is_some_and(|kept| kept.mode == RetentionMode::Full)
	);

	std::fs::write(service.root().join("policy.json"), "{").expect("corrupt");

	assert!(
		service
			.retention("dora", "dora@sena.example", MailClass::Personal)
			.is_err(),
		"no lesser rule is given in its place"
	);
	assert!(service.policy_error().is_some(), "the failure is reported");
	assert!(
		!service
			.policy
			.read()
			.expect("lock")
			.policy
			.rules
			.iter()
			.any(|rule| matches!(rule.scope, Scope::Account(_))),
		"the rule of the account is not kept in memory"
	);
}

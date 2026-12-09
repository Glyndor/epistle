use super::*;

fn rule(scope: Scope, class: Option<MailClass>, mode: Mode, days: u32) -> Rule {
	Rule {
		scope,
		class,
		account_id: None,
		mode,
		days,
	}
}

/// The same rule, written for the account that holds `id`.
fn rule_for(scope: Scope, class: Option<MailClass>, mode: Mode, days: u32, id: AccountId) -> Rule {
	Rule {
		scope,
		class,
		account_id: Some(id),
		mode,
		days,
	}
}

fn metadata(days: u32) -> Option<Retention> {
	Some(Retention {
		mode: RetentionMode::Metadata,
		days,
	})
}

#[test]
fn without_rules_only_transactional_keeps_a_year_of_metadata() {
	let policy = Policy::default();
	assert_eq!(
		policy.retention(("a", None), None, MailClass::Transactional),
		metadata(365)
	);
	assert_eq!(
		policy.retention(("a", None), None, MailClass::Marketing),
		None
	);
	assert_eq!(
		policy.retention(("a", None), None, MailClass::Personal),
		None
	);
}

#[test]
fn the_most_specific_rule_wins_per_tenant_and_account() {
	let mut policy = Policy::default();
	policy.set(rule(Scope::Server, None, Mode::Metadata, 30));
	policy.set(rule(
		Scope::Tenant("sena".into()),
		Some(MailClass::Transactional),
		Mode::Full,
		365,
	));
	policy.set(rule(Scope::Tenant("sena".into()), None, Mode::Metadata, 90));
	policy.set(rule(
		Scope::Account("notices".into()),
		Some(MailClass::Marketing),
		Mode::Off,
		0,
	));
	let full = Some(Retention {
		mode: RetentionMode::Full,
		days: 365,
	});
	assert_eq!(
		policy.retention(("notices", None), Some("SENA"), MailClass::Transactional),
		full
	);
	assert_eq!(
		policy.retention(("notices", None), Some("sena"), MailClass::Personal),
		metadata(90)
	);
	assert_eq!(
		policy.retention(("notices", None), Some("sena"), MailClass::Marketing),
		None
	);
	assert_eq!(
		policy.retention(("other", None), Some("acme"), MailClass::Transactional),
		metadata(30)
	);
	assert_eq!(
		policy.retention(("other", None), None, MailClass::Marketing),
		metadata(30)
	);
}

#[test]
fn transactional_evidence_cannot_be_turned_off() {
	let mut policy = Policy::default();
	policy.set(rule(
		Scope::Server,
		Some(MailClass::Transactional),
		Mode::Off,
		0,
	));
	assert_eq!(
		policy.validate(),
		Err("transactional mail always keeps evidence".into())
	);
	let mut every_class = Policy::default();
	every_class.set(rule(Scope::Server, None, Mode::Off, 0));
	assert_eq!(every_class.validate(), Ok(()));
	assert_eq!(
		every_class.retention(("a", None), None, MailClass::Transactional),
		metadata(365)
	);
}

#[test]
fn rules_are_bounded_and_names_checked() {
	let mut policy = Policy::default();
	policy.set(rule(Scope::Server, None, Mode::Metadata, MAX_DAYS + 1));
	assert!(policy.validate().is_err());
	let mut names = Policy::default();
	names.set(rule(Scope::Account("../x".into()), None, Mode::Metadata, 1));
	assert_eq!(
		names.validate(),
		Err("a tenant or account name is not valid".into())
	);
	let many = Policy {
		rules: vec![rule(Scope::Server, None, Mode::Metadata, 1); MAX_RULES + 1],
	};
	assert!(many.validate().is_err());
}

#[test]
fn set_replaces_and_the_file_round_trips() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut policy = Policy::default();
	policy.set(rule(Scope::Tenant("sena".into()), None, Mode::Metadata, 90));
	policy.set(rule(Scope::Tenant("sena".into()), None, Mode::Full, 365));
	assert_eq!(policy.rules.len(), 1);
	save(dir.path(), &policy).expect("save");
	assert_eq!(load(dir.path()).expect("load"), policy);
	let text = std::fs::read_to_string(dir.path().join("policy.json")).expect("read");
	assert!(text.contains("\"scope\": \"tenant\""), "{text}");
}

#[test]
fn a_narrower_scope_beats_a_narrower_class() {
	let mut policy = Policy::default();
	policy.set(rule(
		Scope::Tenant("sena".into()),
		Some(MailClass::Transactional),
		Mode::Full,
		365,
	));
	policy.set(rule(
		Scope::Account("notices".into()),
		None,
		Mode::Metadata,
		30,
	));
	assert_eq!(
		policy.retention(("notices", None), Some("sena"), MailClass::Transactional),
		metadata(30)
	);
}

fn account_rule(name: &str) -> Rule {
	rule(Scope::Account(name.into()), None, Mode::Full, 30)
}

#[test]
fn removing_two_accounts_at_once_keeps_both_removals() {
	let dir = tempfile::tempdir().expect("tempdir");
	let names: Vec<String> = (0..8).map(|n| format!("user-{n}")).collect();
	let mut policy = Policy::default();
	for name in &names {
		policy.set(account_rule(name));
	}
	policy.set(rule(Scope::Server, None, Mode::Metadata, 30));
	save(dir.path(), &policy).expect("save");

	let barrier = std::sync::Arc::new(std::sync::Barrier::new(names.len()));
	let threads: Vec<_> = names
		.iter()
		.cloned()
		.map(|name| {
			let root = dir.path().to_path_buf();
			let barrier = std::sync::Arc::clone(&barrier);
			std::thread::spawn(move || {
				barrier.wait();
				forget_account(&root, &name, None).expect("forget")
			})
		})
		.collect();
	for thread in threads {
		assert_eq!(thread.join().expect("thread"), 1);
	}

	let left = load(dir.path()).expect("load").rules;
	assert_eq!(
		left.into_iter().map(|rule| rule.scope).collect::<Vec<_>>(),
		vec![Scope::Server],
		"no removal brought back a rule another one had dropped"
	);
}

#[test]
fn a_removal_and_a_change_made_at_once_both_stay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut policy = Policy::default();
	policy.set(account_rule("gone"));
	save(dir.path(), &policy).expect("save");

	let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
	let changer = {
		let root = dir.path().to_path_buf();
		let barrier = std::sync::Arc::clone(&barrier);
		std::thread::spawn(move || {
			barrier.wait();
			update(&root, |policy| {
				policy.set(account_rule("kept"));
				Ok(())
			})
			.expect("update");
		})
	};
	barrier.wait();
	forget_account(dir.path(), "gone", None).expect("forget");
	changer.join().expect("thread");

	let left = load(dir.path()).expect("load");
	assert!(left.holds_account("kept", None), "the change was not lost");
	assert!(
		!left.holds_account("gone", None),
		"the removal was not undone"
	);
}

#[test]
fn a_policy_without_rules_for_the_account_is_neither_locked_nor_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert_eq!(forget_account(dir.path(), "dora", None).expect("forget"), 0);
	assert!(
		std::fs::read_dir(dir.path()).expect("dir").next().is_none(),
		"nothing was created"
	);
	let mut policy = Policy::default();
	policy.set(account_rule("erin"));
	save(dir.path(), &policy).expect("save");
	let before = std::fs::read(dir.path().join("policy.json")).expect("read");
	assert_eq!(forget_account(dir.path(), "dora", None).expect("forget"), 0);
	assert_eq!(
		std::fs::read(dir.path().join("policy.json")).expect("read"),
		before
	);
}

#[test]
fn a_rule_of_an_account_that_no_longer_holds_the_name_does_not_apply() {
	let mut policy = Policy::default();
	let earlier = AccountId::new();
	let later = AccountId::new();
	policy.set(rule_for(
		Scope::Account("dora".into()),
		Some(MailClass::Marketing),
		Mode::Full,
		30,
		earlier,
	));
	// The account the rule was written for keeps its retention.
	assert_eq!(
		policy.retention(("dora", Some(earlier)), None, MailClass::Marketing),
		Some(Retention {
			mode: RetentionMode::Full,
			days: 30
		})
	);
	// The account that took the name does not inherit the rule.
	assert_eq!(
		policy.retention(("dora", Some(later)), None, MailClass::Marketing),
		None
	);
	// A rule written before the identifier existed still applies by name.
	policy.set(rule(
		Scope::Account("dora".into()),
		Some(MailClass::Personal),
		Mode::Full,
		30,
	));
	assert_eq!(
		policy.retention(("dora", Some(later)), None, MailClass::Personal),
		Some(Retention {
			mode: RetentionMode::Full,
			days: 30
		})
	);
}

#[test]
fn a_rule_of_another_account_of_the_same_name_is_not_the_accounts_rule() {
	let mut policy = Policy::default();
	let earlier = AccountId::new();
	let later = AccountId::new();
	policy.set(rule_for(
		Scope::Account("dora".into()),
		None,
		Mode::Full,
		30,
		earlier,
	));
	policy.set(rule(Scope::Account("erin".into()), None, Mode::Full, 30));
	assert!(
		policy.holds_account("dora", Some(earlier)),
		"the rule of the account that held the name is its rule"
	);
	assert!(
		!policy.holds_account("dora", Some(later)),
		"the rule of another account is not the rule of this one"
	);
	assert!(policy.holds_account("erin", Some(later)));
}

#[test]
fn a_removal_drops_the_rules_that_apply_to_the_account_and_leaves_the_others() {
	let mut policy = Policy::default();
	let earlier = AccountId::new();
	let later = AccountId::new();
	policy.set(rule_for(
		Scope::Account("dora".into()),
		None,
		Mode::Full,
		30,
		earlier,
	));
	policy.set(rule(Scope::Account("erin".into()), None, Mode::Full, 30));
	policy.set(rule(Scope::Tenant("acme".into()), None, Mode::Full, 30));
	// The rule of the account that holds the name now is not dropped: it
	// belongs to another account.
	assert_eq!(policy.remove_account("dora", Some(later)), 0);
	assert_eq!(policy.rules.len(), 3);
	// The rule of the account itself, and only it, goes.
	assert_eq!(policy.remove_account("dora", Some(earlier)), 1);
	assert_eq!(policy.rules.len(), 2);
}

#[test]
fn the_rules_of_the_accounts_that_hold_an_identifier_get_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut policy = Policy::default();
	policy.set(rule(Scope::Account("dora".into()), None, Mode::Full, 30));
	policy.set(rule(Scope::Account("erin".into()), None, Mode::Full, 30));
	save(dir.path(), &policy).expect("save");

	let id = AccountId::new();
	let filled = fill_account_ids(dir.path(), |name| (name == "dora").then_some(id)).expect("fill");
	assert_eq!(filled, 1, "only the rule of an account with an identifier");
	let left = load(dir.path()).expect("load");
	assert_eq!(left.rules[0].account_id, Some(id));
	assert_eq!(left.rules[1].account_id, None);

	// A second pass changes nothing and does not write the file.
	let before = std::fs::read(dir.path().join("policy.json")).expect("read");
	assert_eq!(
		fill_account_ids(dir.path(), |name| (name == "dora").then_some(id)).expect("fill"),
		0
	);
	assert_eq!(
		std::fs::read(dir.path().join("policy.json")).expect("read"),
		before
	);
}

#[test]
fn a_rule_of_an_account_without_an_identifier_keeps_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut policy = Policy::default();
	policy.set(rule(Scope::Account("dora".into()), None, Mode::Full, 30));
	save(dir.path(), &policy).expect("save");
	assert_eq!(
		fill_account_ids(dir.path(), |_| None).expect("fill"),
		0,
		"an account without an identifier gives none"
	);
	let left = load(dir.path()).expect("load");
	assert_eq!(left.rules[0].account_id, None);
}

#[test]
fn a_rule_without_an_identifier_applies_to_the_account_that_holds_one() {
	// The rule was written before the identifier existed: the name decides,
	// and the identifier the account holds now does not lock it out.
	let policy = Policy {
		rules: vec![rule(Scope::Account("dora".into()), None, Mode::Full, 30)],
	};
	let id = AccountId::new();
	assert!(
		policy.rules[0].covers(("dora", Some(id)), None),
		"a rule without an identifier applies by name"
	);
}

#[test]
fn a_rule_with_an_identifier_applies_to_an_account_without_one() {
	// One side has no identifier: the name decides, as before the
	// identifier existed.
	let policy = Policy {
		rules: vec![rule_for(
			Scope::Account("dora".into()),
			None,
			Mode::Full,
			30,
			AccountId::new(),
		)],
	};
	assert!(
		policy.rules[0].covers(("dora", None), None),
		"a rule with an identifier applies to an account without one"
	);
}

#[test]
fn a_rule_that_already_holds_an_identifier_keeps_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let earlier = AccountId::new();
	let later = AccountId::new();
	let mut policy = Policy::default();
	policy.set(rule_for(
		Scope::Account("dora".into()),
		None,
		Mode::Full,
		30,
		earlier,
	));
	save(dir.path(), &policy).expect("save");

	let filled = fill_account_ids(dir.path(), |_| Some(later)).expect("fill");
	assert_eq!(
		filled, 0,
		"a rule that holds an identifier is not rewritten"
	);
	let left = load(dir.path()).expect("load");
	assert_eq!(left.rules[0].account_id, Some(earlier));
}

#[test]
fn a_removal_does_not_drop_the_rule_of_another_account_of_the_same_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let earlier = AccountId::new();
	let later = AccountId::new();
	let mut policy = Policy::default();
	policy.set(rule_for(
		Scope::Account("dora".into()),
		None,
		Mode::Full,
		30,
		earlier,
	));
	save(dir.path(), &policy).expect("save");
	let before = std::fs::read(dir.path().join("policy.json")).expect("read");

	let dropped = forget_account(dir.path(), "dora", Some(later)).expect("forget");
	assert_eq!(dropped, 0, "the rule of another account is not dropped");
	assert_eq!(
		std::fs::read(dir.path().join("policy.json")).expect("read"),
		before,
		"the policy is unchanged"
	);
}

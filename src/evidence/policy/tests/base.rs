use super::*;

fn rule(scope: Scope, class: Option<MailClass>, mode: Mode, days: u32) -> Rule {
	Rule {
		scope,
		class,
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
		policy.retention("a", None, MailClass::Transactional),
		metadata(365)
	);
	assert_eq!(policy.retention("a", None, MailClass::Marketing), None);
	assert_eq!(policy.retention("a", None, MailClass::Personal), None);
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
		policy.retention("notices", Some("SENA"), MailClass::Transactional),
		full
	);
	assert_eq!(
		policy.retention("notices", Some("sena"), MailClass::Personal),
		metadata(90)
	);
	assert_eq!(
		policy.retention("notices", Some("sena"), MailClass::Marketing),
		None
	);
	assert_eq!(
		policy.retention("other", Some("acme"), MailClass::Transactional),
		metadata(30)
	);
	assert_eq!(
		policy.retention("other", None, MailClass::Marketing),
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
		every_class.retention("a", None, MailClass::Transactional),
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
		policy.retention("notices", Some("sena"), MailClass::Transactional),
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
				forget_account(&root, &name).expect("forget")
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
	forget_account(dir.path(), "gone").expect("forget");
	changer.join().expect("thread");

	let left = load(dir.path()).expect("load");
	assert!(left.holds_account("kept"), "the change was not lost");
	assert!(!left.holds_account("gone"), "the removal was not undone");
}

#[test]
fn a_policy_without_rules_for_the_account_is_neither_locked_nor_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert_eq!(forget_account(dir.path(), "dora").expect("forget"), 0);
	assert!(
		std::fs::read_dir(dir.path()).expect("dir").next().is_none(),
		"nothing was created"
	);
	let mut policy = Policy::default();
	policy.set(account_rule("erin"));
	save(dir.path(), &policy).expect("save");
	let before = std::fs::read(dir.path().join("policy.json")).expect("read");
	assert_eq!(forget_account(dir.path(), "dora").expect("forget"), 0);
	assert_eq!(
		std::fs::read(dir.path().join("policy.json")).expect("read"),
		before
	);
}

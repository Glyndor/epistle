use super::*;

#[test]
fn a_binding_is_set_and_cleared() {
	let dir = tempfile::tempdir().expect("tempdir");
	bind(dir.path(), "Notices", Some(MailClass::Transactional), None).expect("bind");
	let set = crate::evidence::bindings::BindingSet::open(dir.path()).expect("open");
	assert_eq!(set.account("notices"), Some(MailClass::Transactional));
	bind(dir.path(), "notices", None, None).expect("clear");
	assert_eq!(
		crate::evidence::bindings::load(dir.path())
			.expect("load")
			.accounts
			.len(),
		0
	);
}

#[test]
fn a_binding_records_the_identifier_of_its_account_beside_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	bind(
		dir.path(),
		"Notices",
		Some(MailClass::Transactional),
		Some(id),
	)
	.expect("bind");
	let text = std::fs::read_to_string(dir.path().join("class-binding-ids.json")).expect("ids");
	assert!(text.contains(&id.to_string()), "{text}");
	bind(dir.path(), "notices", None, None).expect("clear");
	assert!(!dir.path().join("class-binding-ids.json").exists());
}

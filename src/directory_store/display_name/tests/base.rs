//! Display names are kept as written (trimmed), bounded, and free of
//! control characters; they can be set, shown and cleared.

use super::super::super::*;

fn store(dir: &std::path::Path) -> AccountStore {
	let carol = Account {
		send: None,
		receive: None,
		name: "carol".to_string(),
		addresses: vec!["carol@example.org".to_string()],
		password_hash: None,
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
		display_name: Some("Carol Static".to_string()),
	};
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		vec![carol],
	)
	.expect("open")
}

fn bob(display_name: Option<&str>) -> DynamicAccount {
	DynamicAccount {
		name: "bob".to_string(),
		addresses: vec!["bob@example.org".to_string()],
		password_hash: "$argon2id$x".to_string(),
		display_name: display_name.map(str::to_string),
		..DynamicAccount::default()
	}
}

#[test]
fn add_keeps_the_display_name_as_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.add(bob(Some("  Ana MARÍA Núñez  "))).expect("add");
	assert_eq!(
		store.display_name("bob").as_deref(),
		Some("Ana MARÍA Núñez")
	);
	let on_disk = std::fs::read_to_string(dir.path().join("accounts.toml")).expect("file");
	assert!(
		on_disk.contains("display_name = \"Ana MARÍA Núñez\""),
		"{on_disk}"
	);
	assert_eq!(store.display_name("carol").as_deref(), Some("Carol Static"));
}

#[test]
fn add_refuses_a_line_break_and_an_overlong_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let error = store
		.add(bob(Some("Bob\r\nBcc: victim@example.net")))
		.expect_err("header injection");
	assert_eq!(
		error.to_string(),
		"invalid account: the display name must not contain control characters or line breaks"
	);
	let error = store
		.add(bob(Some(&"x".repeat(129))))
		.expect_err("too long");
	assert_eq!(
		error.to_string(),
		"invalid account: the display name is 129 characters; the maximum is 128"
	);
	assert!(store.dynamic("bob").is_none(), "nothing was written");
}

#[test]
fn set_display_name_sets_and_clears() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.add(bob(None)).expect("add");
	assert_eq!(store.display_name("bob"), None);
	assert_eq!(
		store
			.set_display_name("bob", " Bob Smith ")
			.expect("set")
			.as_deref(),
		Some("Bob Smith")
	);
	assert_eq!(store.display_name("bob").as_deref(), Some("Bob Smith"));
	assert_eq!(store.set_display_name("bob", "").expect("clear"), None);
	assert_eq!(store.display_name("bob"), None);
	assert!(matches!(
		store.set_display_name("carol", "x"),
		Err(StoreError::NotFound(name)) if name == "carol"
	));
	assert!(matches!(
		store.set_display_name("bob", "a\tb"),
		Err(StoreError::Invalid(_))
	));
}

#[test]
fn conditional_write_refusal_preserves_every_copy_of_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.add(bob(Some("Bob"))).expect("add");
	let path = dir.path().join("accounts.toml");
	let before = std::fs::read(&path).expect("read accounts.toml");
	let directory = store.handle().current();

	for raw in ["Robert", ""] {
		assert!(matches!(
			store.set_display_name_if("bob", raw, |_| false),
			Err(StoreError::NotFound(name)) if name == "bob"
		));
		assert_eq!(store.display_name("bob").as_deref(), Some("Bob"));
		assert_eq!(directory.display_name("bob"), Some("Bob"));
		assert_eq!(std::fs::read(&path).expect("read accounts.toml"), before);
	}
}

#[test]
fn conditional_write_checks_the_account_refreshed_from_disk() {
	let dir = tempfile::tempdir().expect("tempdir");
	let other = store(dir.path());
	let store = store(dir.path());
	store.add(bob(Some("Bob"))).expect("add");
	other.set_disabled("bob", true).expect("suspend");

	let mut calls = 0;
	let result = store.set_display_name_if("bob", "Robert", |account| {
		calls += 1;
		assert!(account.disabled);
		false
	});
	assert!(matches!(result, Err(StoreError::NotFound(name)) if name == "bob"));
	assert_eq!(calls, 1);
	assert!(other.is_disabled("bob"));
	assert_eq!(store.display_name("bob").as_deref(), Some("Bob"));
}

#[test]
fn conditional_write_calls_authorization_once_only_for_valid_dynamic_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.add(bob(Some("Bob"))).expect("add");

	let mut calls = 0;
	store
		.set_display_name_if("bob", "Robert", |_| {
			calls += 1;
			true
		})
		.expect("set");
	assert_eq!(calls, 1);

	for (name, raw, expected) in [
		("bob", "a\tb", "invalid"),
		("carol", "Carol", "not found"),
		("missing", "Missing", "not found"),
	] {
		let result = store.set_display_name_if(name, raw, |_| {
			calls += 1;
			true
		});
		match expected {
			"invalid" => assert!(matches!(result, Err(StoreError::Invalid(_)))),
			_ => assert!(matches!(result, Err(StoreError::NotFound(_)))),
		}
		assert_eq!(calls, 1, "authorization ran for {name}");
	}
}

#[test]
fn the_directory_follows_the_display_names() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store.add(bob(Some("Bob Dynamic"))).expect("add");
	let shown = |name: &str| {
		store
			.handle()
			.current()
			.display_name(name)
			.map(str::to_string)
	};
	assert_eq!(shown("bob").as_deref(), Some("Bob Dynamic"));
	assert_eq!(shown("carol").as_deref(), Some("Carol Static"));
	store.set_display_name("bob", "Robert").expect("set");
	assert_eq!(shown("bob").as_deref(), Some("Robert"));
	store.set_display_name("bob", "").expect("clear");
	assert_eq!(shown("bob"), None);
}

#[test]
fn a_stored_name_that_would_not_pass_is_not_published() {
	for hostile in [
		"Eve\r\nBcc: x@example.org",
		"Eve \u{202e}gnp",
		"Eve\u{2028}two",
	] {
		let dir = tempfile::tempdir().expect("tempdir");
		let carol = Account {
			send: None,
			receive: None,
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: None,
			catch_all: Vec::new(),
			quota_bytes: None,
			forward: Vec::new(),
			forward_keep_local: true,
			allowed_protocols: None,
			display_name: Some(hostile.to_string()),
		};
		let store = AccountStore::open(
			dir.path(),
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			vec![carol],
		)
		.expect("open");
		store.add(bob(Some("Bob"))).expect("add");
		let directory = store.handle().current();
		assert_eq!(directory.display_name("carol"), None, "{hostile:?}");
		assert_eq!(directory.display_name("bob"), Some("Bob"), "control");
	}
}

#[test]
fn a_name_that_reorders_text_is_refused_when_given_but_not_by_the_loose_rule() {
	use super::super::{publishable, validate, validate_new};
	for hostile in [
		"Eve \u{202e}gnp",
		"Eve\u{200f}",
		"Eve\u{2028}two",
		"\u{2066}Eve",
	] {
		assert!(validate_new(hostile).is_err(), "{hostile:?}");
		assert_eq!(publishable(hostile), None, "{hostile:?}");
	}
	assert!(validate("Eve\u{200f}").is_ok(), "recipients keep it");
	assert_eq!(publishable("  Eve  ").as_deref(), Some("Eve"));

	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	assert!(store.add(bob(Some("Bob\u{202e}"))).is_err());
	store.add(bob(Some("Bob"))).expect("add");
	assert!(store.set_display_name("bob", "Bob\u{202e}").is_err());
	assert_eq!(store.display_name("bob").as_deref(), Some("Bob"));
}

/// A name stored before the rule must not block other changes to its account.
#[test]
fn an_account_with_such_a_stored_name_can_still_be_replaced() {
	let dir = tempfile::tempdir().expect("tempdir");
	store(dir.path()).add(bob(Some("Bob Marker"))).expect("add");
	let file = dir.path().join("accounts.toml");
	let text = std::fs::read_to_string(&file).expect("read");
	let hostile = text.replace("Bob Marker", "Bob\u{202e}Marker");
	assert_ne!(text, hostile, "the fixture must differ");
	std::fs::write(&file, hostile).expect("write");

	let store = store(dir.path());
	let kept = store.dynamic("bob").expect("bob");
	store
		.replace_account("bob", kept.clone(), None)
		.expect("the name it already has is not asked again");
	let changed = DynamicAccount {
		display_name: Some("Other\u{202e}".to_string()),
		..kept
	};
	assert!(store.replace_account("bob", changed, None).is_err());
	assert_eq!(store.handle().current().display_name("bob"), None);
}

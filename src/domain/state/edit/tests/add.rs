//! A new domain gets a DKIM key of its own and an SRS secret of its own.

use std::path::Path;

use super::super::super::file::StoredRole;
use super::super::super::tests::Fixture;
use super::super::add::{Signing, discard, prepare};
use super::*;

const NOW: u64 = 20_000 * 86_400;

fn with_dkim(extra: &str) -> Fixture {
	let fixture = Fixture::new("");
	let (pem, _) = crate::dkim::generate_key().unwrap();
	let default = fixture.data_dir.join("default.pem");
	std::fs::write(&default, pem).unwrap();
	fixture.write_config(
		"[\"example.org\"]",
		&format!("[dkim]\nselector = \"s1\"\nkey_file = {default:?}\n{extra}"),
	);
	fixture
}

fn public(file: &Path) -> String {
	crate::dkim::Signer::load("x", file)
		.expect("loads")
		.dns_record_value()
}

fn added(fixture: &Fixture, name: &str, signing: Signing) -> super::super::add::Prepared {
	let prepared = prepare(
		&fixture.load(),
		name,
		StoredRole::Full,
		(signing, false),
		NOW,
	)
	.unwrap();
	commit(&fixture.load(), &prepared.change).unwrap();
	prepared
}

#[test]
fn a_new_domain_gets_a_key_and_a_secret_of_its_own() {
	let fixture = with_dkim("");
	let first = added(&fixture, "a.example", Signing::OwnKey);
	let second = added(&fixture, "b.example", Signing::OwnKey);
	assert_eq!((first.created.len(), second.created.len()), (1, 1));
	let config = fixture.load();
	let dkim = config.dkim.as_ref().unwrap();
	let a = dkim.override_for("a.example").expect("an override");
	let b = dkim.override_for("b.example").expect("an override");
	assert!(a.selector.starts_with("own"), "{}", a.selector);
	assert_ne!(public(&a.key_file), public(&b.key_file));
	assert_ne!(
		public(&a.key_file),
		public(&fixture.data_dir.join("default.pem"))
	);
	let secret = |name| config.srs_domain(name).map(|entry| entry.secret.clone());
	assert!(secret("a.example").is_some());
	assert_ne!(secret("a.example"), secret("b.example"));
}

#[test]
fn dual_signing_gives_the_domain_an_rsa_key_too() {
	let rsa = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/dkim/test_rsa_key.pem");
	let fixture = with_dkim(&format!(
		"rsa_selector = \"s2\"\nrsa_key_file = {:?}\n",
		rsa.display().to_string()
	));
	let prepared = added(&fixture, "a.example", Signing::OwnKey);
	assert_eq!(prepared.created.len(), 2);
	let config = fixture.load();
	let entry = config
		.dkim
		.as_ref()
		.unwrap()
		.override_for("a.example")
		.unwrap();
	assert!(
		entry
			.rsa_key_file
			.as_ref()
			.is_some_and(|file| file.is_file())
	);
	assert!(
		entry
			.rsa_selector
			.as_deref()
			.is_some_and(|s| s.starts_with("ownrsa"))
	);
}

#[test]
fn the_shared_key_and_a_server_without_dkim_make_no_key() {
	let fixture = with_dkim("");
	let shared = added(&fixture, "a.example", Signing::SharedKey);
	assert!(shared.created.is_empty());
	assert!(
		fixture
			.load()
			.dkim
			.unwrap()
			.override_for("a.example")
			.is_none()
	);
	let plain = Fixture::new("");
	let prepared = added(&plain, "a.example", Signing::OwnKey);
	assert!(prepared.created.is_empty());
	assert!(!plain.data_dir.join("keys").exists());
}

#[test]
fn a_dry_run_names_the_key_and_writes_no_file() {
	let fixture = with_dkim("");
	let prepared = prepare(
		&fixture.load(),
		"a.example",
		StoredRole::Full,
		(Signing::OwnKey, true),
		NOW,
	)
	.unwrap();
	assert!(prepared.created.is_empty());
	assert!(prepared.selector.is_some_and(|s| s.starts_with("own")));
	assert!(!fixture.data_dir.join("keys").exists());
}

#[test]
fn a_key_whose_entry_never_reached_the_file_is_removed() {
	let fixture = with_dkim("");
	let prepared = prepare(
		&fixture.load(),
		"a.example",
		StoredRole::Full,
		(Signing::OwnKey, false),
		NOW,
	)
	.unwrap();
	assert!(prepared.created.iter().all(|file| file.is_file()));
	discard(&prepared);
	assert!(prepared.created.iter().all(|file| !file.exists()));
}

#[test]
fn a_domain_the_configuration_file_already_keys_gets_no_second_key() {
	let fixture = with_dkim("");
	let (pem, _) = crate::dkim::generate_key().unwrap();
	let own = fixture.data_dir.join("keys/dkim/old.example/ed25519.pem");
	std::fs::create_dir_all(own.parent().unwrap()).unwrap();
	std::fs::write(&own, pem).unwrap();
	let default = fixture.data_dir.join("default.pem");
	fixture.write_config(
		"[\"example.org\", \"old.example\"]",
		&format!(
			"[dkim]\nselector = \"s1\"\nkey_file = {default:?}\n\
			 [[dkim.domain]]\nname = \"old.example\"\nselector = \"o1\"\nkey_file = {own:?}\n"
		),
	);
	commit(
		&fixture.load(),
		&Change::Remove {
			name: "old.example".into(),
		},
	)
	.unwrap();
	assert!(own.is_file());
	assert!(!fixture.data_dir.join("keys/dkim/removed").exists());
	let again = added(&fixture, "old.example", Signing::OwnKey);
	assert!(again.created.is_empty(), "the configured key is used again");
	assert_eq!(
		fixture
			.load()
			.dkim
			.unwrap()
			.override_for("old.example")
			.unwrap()
			.selector,
		"o1"
	);
}

#[test]
fn removing_and_recreating_a_domain_replaces_its_key_and_selector() {
	let fixture = with_dkim("");
	added(&fixture, "a.example", Signing::OwnKey);
	let old = fixture
		.state()
		.unwrap()
		.domain("a.example")
		.unwrap()
		.dkim
		.clone()
		.unwrap();
	let old_public = public(&old.key_file);
	let key_dir = old.key_file.parent().unwrap();
	std::fs::write(key_dir.join("extra"), "keep the entire directory").unwrap();
	let removed = commit(
		&fixture.load(),
		&Change::Remove {
			name: "A.EXAMPLE".into(),
		},
	)
	.unwrap();
	assert!(
		removed.after.domain("a.example").is_none(),
		"the selector leaves the state with the domain"
	);
	assert!(!key_dir.exists());
	let archives: Vec<_> = std::fs::read_dir(fixture.data_dir.join("keys/dkim/removed"))
		.unwrap()
		.map(|entry| entry.unwrap().path())
		.collect();
	assert_eq!(archives.len(), 1);
	assert!(
		archives[0]
			.file_name()
			.unwrap()
			.to_str()
			.unwrap()
			.starts_with("a.example-")
	);
	assert_eq!(public(&archives[0].join("ed25519.pem")), old_public);
	assert_eq!(
		std::fs::read_to_string(archives[0].join("extra")).unwrap(),
		"keep the entire directory"
	);
	let mut selectors = vec![old.selector.clone()];
	let history = std::fs::read_to_string(archives[0].join("selectors")).unwrap();
	assert!(history.lines().any(|selector| selector == old.selector));
	for suffix in 2..=3 {
		let next = added(&fixture, "a.example", Signing::OwnKey);
		let selector = next.selector.unwrap();
		assert_eq!(selector, format!("{}x{suffix}", old.selector));
		assert!(!selectors.contains(&selector));
		selectors.push(selector);
		let key = fixture
			.state()
			.unwrap()
			.domain("a.example")
			.unwrap()
			.dkim
			.clone()
			.unwrap();
		assert_ne!(public(&key.key_file), old_public);
		commit(
			&fixture.load(),
			&Change::Remove {
				name: "a.example".into(),
			},
		)
		.unwrap();
	}
}

#[test]
fn a_failed_archive_does_not_prevent_removal_or_reuse_the_leftover_key() {
	let fixture = with_dkim("");
	added(&fixture, "a.example", Signing::OwnKey);
	let old = fixture
		.state()
		.unwrap()
		.domain("a.example")
		.unwrap()
		.dkim
		.clone()
		.unwrap();
	let old_public = public(&old.key_file);
	let removed = fixture.data_dir.join("keys/dkim/removed");
	std::fs::write(&removed, "not a directory").unwrap();
	let done = commit(
		&fixture.load(),
		&Change::Remove {
			name: "a.example".into(),
		},
	)
	.unwrap();
	let warning = done.archived.expect("archive failure is reported");
	assert!(warning.contains("a.example"));
	assert!(warning.contains("were not archived"));
	assert!(fixture.state().unwrap().domain("a.example").is_none());
	assert!(old.key_file.exists());
	assert!(
		prepare(
			&fixture.load(),
			"a.example",
			StoredRole::Full,
			(Signing::OwnKey, false),
			NOW
		)
		.is_err()
	);
	std::fs::remove_file(removed).unwrap();
	let next = added(&fixture, "a.example", Signing::OwnKey);
	assert_ne!(next.selector.as_ref(), Some(&old.selector));
	assert_ne!(public(&old.key_file), old_public);
}

#[test]
fn an_unretired_leftover_key_requires_manual_intervention() {
	let fixture = with_dkim("");
	let dir = fixture.data_dir.join("keys/dkim/a.example");
	std::fs::create_dir_all(&dir).unwrap();
	std::fs::write(dir.join("ed25519.pem"), "unclaimed key").unwrap();
	let error = prepare(
		&fixture.load(),
		"a.example",
		StoredRole::Full,
		(Signing::OwnKey, false),
		NOW,
	)
	.unwrap_err()
	.to_string();
	assert!(error.contains(&dir.display().to_string()));
	assert!(error.contains("by hand (keep its `selectors` file when it has one)"));
	assert!(!dir.join("retired").exists());
}

#[test]
fn a_retired_leftover_is_archived_before_a_new_key_is_created() {
	let fixture = with_dkim("");
	let dir = fixture.data_dir.join("keys/dkim/a.example");
	std::fs::create_dir_all(&dir).unwrap();
	std::fs::write(dir.join("ed25519.pem"), "unclaimed key").unwrap();
	std::fs::write(dir.join("selectors"), "old-selector").unwrap();
	std::fs::write(dir.join("retired"), "").unwrap();
	let prepared = prepare(
		&fixture.load(),
		"a.example",
		StoredRole::Full,
		(Signing::OwnKey, false),
		NOW,
	)
	.unwrap();
	assert_eq!(prepared.created, vec![dir.join("ed25519.pem")]);
	let archive = std::fs::read_dir(fixture.data_dir.join("keys/dkim/removed"))
		.unwrap()
		.next()
		.unwrap()
		.unwrap()
		.path();
	assert_eq!(
		std::fs::read_to_string(archive.join("ed25519.pem")).unwrap(),
		"unclaimed key"
	);
	assert_ne!(
		std::fs::read_to_string(dir.join("ed25519.pem")).unwrap(),
		"unclaimed key"
	);
}

#[test]
fn importing_the_seed_archives_keys_of_domains_it_removes() {
	let fixture = with_dkim("");
	added(&fixture, "a.example", Signing::OwnKey);
	let dir = fixture.data_dir.join("keys/dkim/a.example");
	let done = commit(&fixture.load(), &Change::Import).unwrap();
	assert!(done.changed);
	assert!(done.archived.is_none());
	assert!(done.after.domain("a.example").is_none());
	assert!(!dir.exists());
	assert_eq!(
		std::fs::read_dir(fixture.data_dir.join("keys/dkim/removed"))
			.unwrap()
			.count(),
		1
	);
}

#[test]
fn an_add_cannot_commit_a_key_moved_by_a_removal() {
	let fixture = with_dkim("");
	let prepared = added(&fixture, "a.example", Signing::OwnKey);
	commit(
		&fixture.load(),
		&Change::Remove {
			name: "a.example".into(),
		},
	)
	.unwrap();
	let error = commit(&fixture.load(), &prepared.change)
		.unwrap_err()
		.to_string();
	assert!(error.contains("removed while it was being added"));
	assert!(fixture.state().unwrap().domain("a.example").is_none());
}

#[test]
fn disabling_and_enabling_a_domain_keeps_its_key_in_place() {
	let fixture = with_dkim("");
	let prepared = added(&fixture, "a.example", Signing::OwnKey);
	for enabled in [false, true] {
		let done = commit(
			&fixture.load(),
			&Change::SetEnabled {
				name: "a.example".into(),
				enabled,
			},
		)
		.unwrap();
		assert!(done.archived.is_none());
		assert!(prepared.created.iter().all(|path| path.is_file()));
		assert!(!fixture.data_dir.join("keys/dkim/removed").exists());
	}
}

#[test]
fn a_key_named_by_another_configured_domain_is_not_archived() {
	let fixture = with_dkim("");
	let prepared = added(&fixture, "a.example", Signing::OwnKey);
	let key_file = fixture.data_dir.join("keys/dkim/a.example/ed25519.pem");
	let default = fixture.data_dir.join("default.pem");
	fixture.write_config(
		"[\"example.org\"]",
		&format!("[dkim]\nselector = 's1'\nkey_file = {default:?}\n[[dkim.domain]]\nname = 'other.example'\nselector = 'other'\nkey_file = {key_file:?}\n"),
	);
	let done = commit(
		&fixture.load(),
		&Change::Remove {
			name: "a.example".into(),
		},
	)
	.unwrap();
	assert!(done.changed);
	assert!(done.archived.is_none());
	assert!(prepared.created.iter().all(|file| file.is_file()));
	assert!(key_file.is_file());
	assert!(!fixture.data_dir.join("keys/dkim/removed").exists());
}

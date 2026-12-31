//! A masked address and an app password record the identifier of their account,
//! and are not served to a later account that takes the same name.

use super::base::{dynamic, open_store, resolves};
use super::*;
use crate::config::Protocol;
use crate::smtp::auth::tests::base::hash;
use crate::smtp::directory::Resolution;

fn with_bob(dir: &std::path::Path) -> (AccountStore, AccountId) {
	let store = open_store(dir);
	store
		.add(dynamic("bob", "bob@example.org"))
		.expect("add bob");
	let id = store.account_id("bob").expect("bob has an identifier");
	(store, id)
}

fn app(label: &str, secret: &str, account_id: Option<AccountId>) -> AppPassword {
	AppPassword {
		number: 0,
		rotated_from: 0,
		label: label.to_string(),
		hash: hash(secret),
		expires_at: None,
		ip_cidr: None,
		save_sent: None,
		account_id,
		protocols: None,
		created_at: None,
	}
}

#[test]
fn a_masked_address_of_an_earlier_holder_of_the_name_does_not_resolve() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	let mine = store
		.add_masked("bob", "shop", "example.org", 1)
		.expect("masked address");
	assert_eq!(mine.owner_id, Some(id));
	let stale = store
		.masked_handle()
		.write()
		.expect("masked lock")
		.add_owned("bob", Some(AccountId::new()), "old", "example.org", 2)
		.expect("stale address");
	let legacy = store
		.masked_handle()
		.write()
		.expect("masked lock")
		.add("bob", "legacy", "example.org", 3)
		.expect("legacy address");
	store.reload_masked().expect("reload");
	let handle = store.handle();
	assert_eq!(
		resolves(&handle, &mine.address),
		Resolution::Account("bob".to_string())
	);
	assert_eq!(resolves(&handle, &stale.address), Resolution::UnknownUser);
	assert_eq!(
		resolves(&handle, &legacy.address),
		Resolution::Account("bob".to_string())
	);
}

#[test]
fn an_app_password_of_an_earlier_holder_of_the_name_does_not_sign_in() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	store
		.add_app_password("bob", app("phone", "current-secret", None))
		.expect("add app password");
	let text = std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file");
	assert!(text.contains(&id.to_string()), "{text}");
	let mut disk = AppPasswordStore::open(dir.path()).expect("open");
	disk.add("bob", app("old", "earlier-secret", Some(AccountId::new())))
		.expect("add earlier");
	disk.add("bob", app("legacy", "legacy-secret", None))
		.expect("add legacy");
	store.reload_app_passwords().expect("reload");
	let directory = store.handle().current();
	let signs_in = |secret: &str| directory.authenticate("bob", secret, Protocol::Imap);
	assert_eq!(signs_in("current-secret"), Some("bob".to_string()));
	assert_eq!(signs_in("legacy-secret"), Some("bob".to_string()));
	assert_eq!(signs_in("earlier-secret"), None);
}

#[test]
fn a_masked_address_of_an_earlier_holder_does_not_fall_to_a_catch_all() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = with_bob(dir.path());
	store
		.add(DynamicAccount {
			catch_all: vec!["example.org".to_string()],
			..dynamic("carol", "carol@example.org")
		})
		.expect("add carol");
	let stale = store
		.masked_handle()
		.write()
		.expect("masked lock")
		.add_owned("bob", Some(AccountId::new()), "old", "example.org", 1)
		.expect("stale address");
	store.reload_masked().expect("reload");
	let handle = store.handle();
	assert_eq!(resolves(&handle, &stale.address), Resolution::UnknownUser);
	assert_eq!(
		resolves(&handle, "nobody@example.org"),
		Resolution::Account("carol".to_string())
	);
}

#[test]
fn a_later_holder_of_the_name_does_not_see_the_masked_addresses_of_an_earlier_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	store
		.masked_handle()
		.write()
		.expect("masked lock")
		.add_owned("bob", Some(AccountId::new()), "old", "example.org", 1)
		.expect("stale address");
	let mine = store
		.add_masked("bob", "shop", "example.org", 2)
		.expect("mine");
	assert_eq!(mine.owner_id, Some(id));
	let listed = store.list_masked("bob");
	assert_eq!(listed.len(), 1);
	assert_eq!(listed[0].address, mine.address);
}

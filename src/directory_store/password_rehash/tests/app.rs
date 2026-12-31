//! The same rewrite for an app password, written to `app_passwords.toml`.

use super::*;
use crate::directory_store::{AppPassword, AppPasswordStore};
use crate::smtp::auth::{cost, verify_password};

/// The app secret used by these tests: distinct from the account password.
fn secret() -> &'static str {
	fixtures::second_password()
}

/// A store holding `alice` and her app password `phone` with `hash`.
fn store_with_app(dir: &Path, hash: String) -> std::sync::Arc<AccountStore> {
	let store = store_with(dir, hash_at(DEFAULT)).into_shared();
	store
		.add_app_password(
			"alice",
			AppPassword {
				number: 0,
				rotated_from: 0,
				label: "phone".to_string(),
				hash,
				expires_at: None,
				ip_cidr: None,
				save_sent: None,
				account_id: None,
				protocols: None,
				created_at: None,
			},
		)
		.expect("add app password");
	store
}

/// The hash of `alice`'s app password as persisted, read through a fresh
/// store so the assertion sees `app_passwords.toml`, not memory.
fn persisted_app(dir: &Path) -> String {
	AppPasswordStore::open(dir)
		.expect("open")
		.for_account("alice")
		.first()
		.expect("phone")
		.hash
		.clone()
}

fn hash_of(secret: &str, cost: Argon2Cost) -> String {
	hash_password_with_cost(
		secret,
		cost,
		&crate::smtp::auth::fresh_salt().expect("salt"),
	)
	.expect("hash")
}

#[test]
fn an_app_password_below_the_cost_in_force_is_rewritten() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	let signed_in = cost::scoped(STRONGER, || login(&store, secret()));
	assert_eq!(signed_in.as_deref(), Some("alice"));

	let stored = persisted_app(dir.path());
	assert_ne!(stored, old);
	assert_eq!(parameters(&stored), "m=32768,t=3,p=2");
	assert!(verify_password(&stored, secret()));
	// The live directory serves the new hash as well.
	assert_eq!(login(&store, secret()).as_deref(), Some("alice"));
	// The account password is untouched.
	assert_eq!(
		parameters(&persisted(dir.path()).password_hash),
		"m=19456,t=2,p=1"
	);
}

#[test]
fn a_stronger_app_password_hash_is_never_lowered() {
	let dir = tempfile::tempdir().expect("dir");
	let strong = hash_of(secret(), STRONGER);
	let store = store_with_app(dir.path(), strong.clone());
	assert_eq!(login(&store, secret()).as_deref(), Some("alice"));
	assert_eq!(persisted_app(dir.path()), strong);
}

#[test]
fn a_wrong_app_secret_never_rewrites() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	let signed_in = cost::scoped(STRONGER, || login(&store, fixtures::wrong_password()));
	assert_eq!(signed_in, None);
	assert_eq!(persisted_app(dir.path()), old);
}

#[test]
fn a_secret_rotated_in_the_meantime_is_not_put_back() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	let rotated = hash_of(fixtures::wrong_password(), DEFAULT);
	AppPasswordStore::open(dir.path())
		.expect("open")
		.rotate("alice", "phone", rotated.clone())
		.expect("rotate");
	cost::scoped(STRONGER, || {
		store.rehash_app_password("alice", "phone", &old, secret());
	});
	assert_eq!(persisted_app(dir.path()), rotated);
}

#[test]
fn a_class_bound_to_an_app_password_follows_it_to_the_rewritten_hash() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	crate::evidence::bindings::update(dir.path(), |bindings| {
		bindings.credentials.insert(
			crate::evidence::bindings::app_password_key(&old),
			crate::evidence::MailClass::Transactional,
		);
	})
	.expect("bind");
	let signed_in = cost::scoped(STRONGER, || login(&store, secret()));
	assert_eq!(signed_in.as_deref(), Some("alice"));
	let stored = persisted_app(dir.path());
	assert_ne!(stored, old);
	let credentials = crate::evidence::bindings::load(dir.path())
		.expect("bindings")
		.credentials;
	assert_eq!(
		credentials.get(&crate::evidence::bindings::app_password_key(&stored)),
		Some(&crate::evidence::MailClass::Transactional),
		"the class did not follow the app password to its rewritten hash"
	);
	assert!(
		!credentials.contains_key(&crate::evidence::bindings::app_password_key(&old)),
		"the binding of the old hash was kept"
	);
}

#[test]
fn a_sign_in_that_rewrites_an_app_password_without_a_class_writes_no_bindings() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	let signed_in = cost::scoped(STRONGER, || login(&store, secret()));
	assert_eq!(signed_in.as_deref(), Some("alice"));
	assert_ne!(persisted_app(dir.path()), old);
	assert!(
		!dir.path().join("class-bindings.json").exists(),
		"a credential without a class wrote the class bindings"
	);
}

#[test]
fn a_class_carried_to_a_rewrite_that_is_not_written_is_dropped() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	crate::evidence::bindings::update(dir.path(), |bindings| {
		bindings.credentials.insert(
			crate::evidence::bindings::app_password_key(&old),
			crate::evidence::MailClass::Transactional,
		);
	})
	.expect("bind");
	let rotated = hash_of(fixtures::wrong_password(), DEFAULT);
	AppPasswordStore::open(dir.path())
		.expect("open")
		.rotate("alice", "phone", rotated.clone())
		.expect("rotate");
	cost::scoped(STRONGER, || {
		store.rehash_app_password("alice", "phone", &old, secret());
	});
	assert_eq!(persisted_app(dir.path()), rotated);
	let credentials = crate::evidence::bindings::load(dir.path())
		.expect("bindings")
		.credentials;
	assert_eq!(
		credentials.len(),
		1,
		"a binding was left for a hash that was never stored"
	);
	assert!(credentials.contains_key(&crate::evidence::bindings::app_password_key(&old)));
}

/// A write that fails before anything is stored leaves the class on the old
/// hash only: the binding made for the new hash is dropped. The lock file of
/// the app passwords is a directory here, so the write cannot take its lock,
/// whoever runs the test.
#[test]
fn a_failed_write_drops_the_class_carried_to_the_new_hash() {
	let dir = tempfile::tempdir().expect("dir");
	let old = hash_of(secret(), DEFAULT);
	let store = store_with_app(dir.path(), old.clone());
	crate::evidence::bindings::update(dir.path(), |bindings| {
		bindings.credentials.insert(
			crate::evidence::bindings::app_password_key(&old),
			crate::evidence::MailClass::Transactional,
		);
	})
	.expect("bind");
	// The lock file the store made is put out of the way by a directory of its name.
	let lock = dir.path().join(".app_passwords.toml.lock");
	std::fs::remove_file(&lock).expect("the lock file");
	std::fs::create_dir(&lock).expect("lock directory");
	cost::scoped(STRONGER, || {
		store.rehash_app_password("alice", "phone", &old, secret());
	});
	assert_eq!(persisted_app(dir.path()), old, "nothing was written");
	let credentials = crate::evidence::bindings::load(dir.path())
		.expect("bindings")
		.credentials;
	assert_eq!(
		credentials.len(),
		1,
		"a binding was left for a hash that was never stored"
	);
	assert!(credentials.contains_key(&crate::evidence::bindings::app_password_key(&old)));
}

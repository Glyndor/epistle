//! The suspension of a dynamic account ends the sessions it had, even when the
//! account is enabled again before their next check. Each write path that can
//! change `disabled` is run as a suspension followed by a re-enable.

use crate::config::Protocol;
use crate::directory_store::{AccountChanges, AccountStore, AppPassword, DynamicAccount};
use crate::smtp::auth::tests::base::hash;
use crate::test_support::fixtures;

const NAME: &str = "alice";
const APP: &str = "laptop";

fn store(dir: &std::path::Path, password_hash: &str) -> AccountStore {
	let store = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: NAME.to_string(),
			addresses: vec![format!("{NAME}@example.org")],
			password_hash: password_hash.to_string(),
			..DynamicAccount::default()
		})
		.expect("add alice");
	store
		.add_app_password(
			NAME,
			AppPassword {
				number: 0,
				rotated_from: 0,
				label: APP.to_string(),
				hash: hash(fixtures::second_password()),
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

fn mark(store: &AccountStore) -> Option<u64> {
	store.handle().current().credential_mark(NAME)
}

/// Runs `op` to suspend the account and then to enable it again, with no
/// session check in between, and asserts that the sessions held before do not
/// hold after.
fn a_suspension_and_a_re_enable_end_the_sessions(op: impl Fn(&AccountStore, &str, bool)) {
	let dir = tempfile::tempdir().expect("tempdir");
	let password_hash = hash(fixtures::password());
	let store = store(dir.path(), &password_hash);
	let before = store.handle().current();
	let signed = before.signed_in(NAME, Protocol::Imaps);
	let app = before.signed_in_with(NAME, Protocol::Imaps, Some(APP));
	assert!(before.session_is_current(NAME, signed));
	assert!(before.session_is_current(NAME, app));
	let mark_before = mark(&store);

	op(&store, &password_hash, true);
	op(&store, &password_hash, false);

	let after = store.handle().current();
	assert!(!after.session_is_current(NAME, signed));
	assert!(!after.session_is_current(NAME, app));
	assert_ne!(mark(&store), mark_before);
	assert!(
		store
			.handle()
			.current()
			.authenticate_with_ip(NAME, fixtures::password(), None, Protocol::Imaps)
			.is_some()
	);
}

#[test]
fn a_set_disabled_re_enable_ends_the_sessions() {
	a_suspension_and_a_re_enable_end_the_sessions(|store, _, disabled| {
		store.set_disabled(NAME, disabled).expect("set disabled");
	});
}

#[test]
fn a_change_account_re_enable_ends_the_sessions() {
	a_suspension_and_a_re_enable_end_the_sessions(|store, _, disabled| {
		store
			.change_account_if(
				NAME,
				AccountChanges {
					disabled: Some(disabled),
					..AccountChanges::default()
				},
				|_| true,
			)
			.expect("change account");
	});
}

#[test]
fn a_replace_account_re_enable_ends_the_sessions() {
	a_suspension_and_a_re_enable_end_the_sessions(|store, password_hash, disabled| {
		store
			.replace_account(
				NAME,
				DynamicAccount {
					name: NAME.to_string(),
					addresses: vec![format!("{NAME}@example.org")],
					password_hash: password_hash.to_string(),
					disabled,
					..DynamicAccount::default()
				},
				None,
			)
			.expect("replace account");
	});
}

#[test]
fn suspending_an_account_already_disabled_moves_no_mark() {
	let dir = tempfile::tempdir().expect("tempdir");
	let password_hash = hash(fixtures::password());
	let store = store(dir.path(), &password_hash);
	store.set_disabled(NAME, true).expect("suspend");
	let mark_disabled = mark(&store);
	store.set_disabled(NAME, true).expect("suspend again");
	assert_eq!(mark(&store), mark_disabled);
}

#[test]
fn enabling_an_enabled_account_moves_no_mark() {
	let dir = tempfile::tempdir().expect("tempdir");
	let password_hash = hash(fixtures::password());
	let store = store(dir.path(), &password_hash);
	let before = mark(&store);
	assert!(!store.set_disabled(NAME, false).expect("enable"));
	assert_eq!(mark(&store), before);
	store
		.change_account_if(
			NAME,
			AccountChanges {
				disabled: Some(false),
				..AccountChanges::default()
			},
			|_| true,
		)
		.expect("change account");
	assert_eq!(mark(&store), before);
}

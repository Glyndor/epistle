//! Tests for `epistle account sign-out`: the sessions of one account end,
//! its password and second factor stay, and only server-kept accounts can
//! be signed out.

use std::process::ExitCode;

use super::account_subcommand::{DYNAMIC_NAME, STATIC_NAME, build, reload_store};
use crate::cli::account;
use crate::config::Protocol;
use crate::directory_store::StoreError;
use crate::smtp::auth::tests::base::fixture_password;

const OTHER_NAME: &str = "carol";

fn add_other(store: &crate::directory_store::AccountStore) {
	store
		.add(crate::directory_store::DynamicAccount {
			name: OTHER_NAME.to_string(),
			addresses: vec![format!("{OTHER_NAME}@example.org")],
			password_hash: crate::smtp::auth::tests::base::hash(fixture_password()),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add carol");
}

#[test]
fn sign_out_ends_the_session_opened_before_and_a_new_sign_in_works() {
	let harness = build();
	let store = reload_store(&harness);
	let signed = store
		.handle()
		.current()
		.signed_in(DYNAMIC_NAME, Protocol::Imaps);
	assert!(
		store
			.handle()
			.current()
			.session_is_current(DYNAMIC_NAME, signed)
	);
	let mut out = Vec::new();
	assert_eq!(
		account::sign_out_with_store(&store, DYNAMIC_NAME, &mut out, false),
		std::process::ExitCode::SUCCESS
	);
	let store = reload_store(&harness);
	assert!(
		!store
			.handle()
			.current()
			.session_is_current(DYNAMIC_NAME, signed),
		"a session opened before the sign-out must not stay current"
	);
	assert!(
		store
			.handle()
			.current()
			.authenticate(DYNAMIC_NAME, fixture_password(), Protocol::Imaps)
			.is_some(),
		"the password stays, so a new sign-in works"
	);
}

#[test]
fn sign_out_prints_what_stays_and_what_ends() {
	let harness = build();
	let store = reload_store(&harness);
	let mut out = Vec::new();
	let code = account::sign_out_with_store(&store, DYNAMIC_NAME, &mut out, false);
	assert_eq!(code, ExitCode::SUCCESS);
	let text = String::from_utf8(out).expect("utf8");
	assert!(
		text.contains(&format!(
			"sessions of {DYNAMIC_NAME} end at their next check; the password, the second factor and the app passwords stay"
		)),
		"unexpected output: {text}"
	);
}

#[test]
fn sign_out_leaves_another_account_untouched() {
	let harness = build();
	let store = reload_store(&harness);
	add_other(&store);
	let store = reload_store(&harness);
	let signed = store
		.handle()
		.current()
		.signed_in(OTHER_NAME, Protocol::Imaps);
	let code = account::sign_out_with_store(&store, DYNAMIC_NAME, &mut std::io::sink(), false);
	assert_eq!(code, ExitCode::SUCCESS);
	let store = reload_store(&harness);
	assert!(
		store
			.handle()
			.current()
			.session_is_current(OTHER_NAME, signed)
	);
	assert!(
		store
			.handle()
			.current()
			.authenticate(OTHER_NAME, fixture_password(), Protocol::Imaps)
			.is_some()
	);
}

#[test]
fn sign_out_of_an_unknown_account_fails_with_not_found_exit() {
	let harness = build();
	let store = reload_store(&harness);
	let mut out = Vec::new();
	assert_eq!(
		account::sign_out_with_store(&store, "ghost", &mut out, false),
		crate::cli::exit::for_store_error(&StoreError::NotFound("ghost".to_owned()))
	);
	assert!(out.is_empty(), "a failed sign-out prints no success line");
}

#[test]
fn sign_out_of_a_configuration_account_is_refused_by_the_store() {
	let harness = build();
	let store = reload_store(&harness);
	assert!(matches!(
		store.sign_out(STATIC_NAME),
		Err(StoreError::NotFound(_))
	));
	assert_eq!(
		account::sign_out_with_store(&store, STATIC_NAME, &mut std::io::sink(), false),
		crate::cli::exit::for_store_error(&StoreError::NotFound(STATIC_NAME.to_owned()))
	);
}

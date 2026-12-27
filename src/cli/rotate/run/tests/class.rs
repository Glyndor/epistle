//! The evidence class of a credential follows it to its new hash through a
//! rotation run, as it does for an API key.

use std::process::ExitCode;

use crate::directory_store::app_passwords::AppPasswordStore;
use crate::evidence::MailClass;
use crate::evidence::bindings::{api_key_key, app_password_key, load, update};

use super::checks::rotated_once;
use super::fixture::{APP, KEYS, run, server};

const NOW: u64 = 1_900_000_000;

#[test]
fn a_class_bound_to_an_app_password_is_bound_to_its_new_hash_by_a_run() {
	let server = server();
	update(&server.data_dir, |bindings| {
		bindings
			.credentials
			.insert(app_password_key(&server.app_hash), MailClass::Transactional);
	})
	.unwrap();
	let ran = run(&server.config, NOW);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	let stored = AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.for_account(APP.0)
		.iter()
		.find(|app| app.label == APP.1)
		.map(|app| app.hash.clone())
		.expect("the app password is still there");
	let credentials = load(&server.data_dir).unwrap().credentials;
	assert_eq!(
		credentials.get(&app_password_key(&stored)),
		Some(&MailClass::Transactional),
		"the class did not follow the app password to its new hash"
	);
	assert!(
		!credentials.contains_key(&app_password_key(&server.app_hash)),
		"the binding of the old hash was kept"
	);
}

#[test]
fn a_class_bound_to_an_api_key_is_bound_to_its_new_hash_by_a_run() {
	let server = server();
	update(&server.data_dir, |bindings| {
		bindings
			.credentials
			.insert(api_key_key(&server.key_hashes[0]), MailClass::Marketing);
	})
	.unwrap();
	let ran = run(&server.config, NOW);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	let stored = crate::api::ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.hash_of(KEYS[0])
		.expect("the key is still there");
	let credentials = load(&server.data_dir).unwrap().credentials;
	assert_eq!(
		credentials.get(&api_key_key(&stored)),
		Some(&MailClass::Marketing)
	);
	assert!(!credentials.contains_key(&api_key_key(&server.key_hashes[0])));
}

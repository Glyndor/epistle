//! A cut run finished after the secrets file it kept was lost, after an API
//! key or a domain the run had planned was revoked or removed, and after an
//! app password it had planned was renamed or rehashed.

use std::process::ExitCode;

use serde_json::Value;

use crate::api::ApiKeyStore;
use crate::config::Config;
use crate::directory_store::app_passwords::AppPasswordStore;
use crate::evidence::MailClass;
use crate::evidence::bindings::{app_password_key, load, update};

use super::super::journal::{Intent, Journal, Kind, Scope, State, Step};
use super::super::secrets::{Secrets, digest};
use super::super::steps::{self, Context};
use super::checks::{account_reset, rotated_once};
use super::fixture::{APP, KEYS, Server, rotate_dir, run, server};

pub(super) const NOW: u64 = 1_900_000_000;

/// The steps a run planned for the server, and the notes of the plan.
pub(super) fn planned(server: &Server) -> (Vec<Step>, Vec<String>) {
	let config = Config::load(&server.config).expect("the configuration loads");
	let context = Context {
		path: server.config.as_path(),
		config: &config,
		now: NOW,
		scope: Scope::All,
	};
	steps::plan(&context).expect("the plan")
}

/// The planned step of `kind` for `item`.
pub(super) fn step_of<'a>(steps: &'a mut [Step], kind: Kind, item: &str) -> &'a mut Step {
	steps
		.iter_mut()
		.find(|step| step.kind == kind && step.item == item)
		.expect("the step was planned")
}

/// Leave the journal of a run cut right after it planned `steps`.
pub(super) fn save_journal(server: &Server, steps: Vec<Step>, notes: Vec<String>) {
	drop(super::super::lock(&server.data_dir).unwrap());
	let dir = super::super::journal::dir(&server.data_dir);
	Journal::new(Scope::All, NOW, steps, notes)
		.save(&dir)
		.expect("the journal is saved");
}

pub(super) fn random_secret() -> String {
	crate::queue::srs::generate_secret().expect("random bytes")
}

#[test]
fn a_cut_run_whose_secrets_file_is_gone_makes_new_secrets_for_its_credentials() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	// The first key was rotated by the cut run and its secret was never
	// printed, because the report comes last: the store holds a digest that
	// nobody has the secret of, and the step is done.
	let lost = crate::api::api_keys::sha256_hash(&random_secret());
	let mut keys = ApiKeyStore::open(&server.data_dir).unwrap();
	keys.rotate(KEYS[0], lost.clone()).unwrap();
	let key = step_of(&mut steps, Kind::ApiKey, KEYS[0]);
	key.state = State::Done;
	key.intent = Some(Intent::Replace {
		old: Some(server.key_hashes[0].clone()),
		new: lost,
	});
	// The second key and the app password were prepared with secrets that
	// are not on disk, and nothing was stored yet.
	let key = step_of(&mut steps, Kind::ApiKey, KEYS[1]);
	key.state = State::Prepared;
	key.intent = Some(Intent::Replace {
		old: Some(server.key_hashes[1].clone()),
		new: crate::api::api_keys::sha256_hash(&random_secret()),
	});
	let app = step_of(&mut steps, Kind::AppPassword, APP.1);
	app.state = State::Prepared;
	app.intent = Some(Intent::Replace {
		old: Some(server.app_hash.clone()),
		new: crate::smtp::auth::hash_password(&random_secret()).unwrap(),
	});
	save_journal(&server, steps, notes);
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let result = rotated_once(&server, &ran.out);
	assert_eq!(result["resumed"], true);
}

#[test]
fn a_cut_run_whose_secrets_file_is_kept_hands_over_the_secret_it_kept() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let kept = random_secret();
	let key = step_of(&mut steps, Kind::ApiKey, KEYS[1]);
	let secret_key = key.secret_key();
	key.state = State::Prepared;
	key.intent = Some(Intent::Replace {
		old: Some(server.key_hashes[1].clone()),
		new: crate::api::api_keys::sha256_hash(&kept),
	});
	save_journal(&server, steps, notes);
	let dir = super::super::journal::dir(&server.data_dir);
	let mut secrets = Secrets::open(&dir).unwrap();
	secrets.put(secret_key, kept.clone()).unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	let rows = result["secrets"].as_array().unwrap();
	let handed = rows
		.iter()
		.find(|row| row["kind"] == "api-key" && row["item"] == KEYS[1])
		.and_then(|row| row["secret"].as_str())
		.expect("the kept secret is handed over");
	assert_eq!(handed, kept.as_str());
}

#[test]
fn a_cut_run_whose_planned_api_key_was_revoked_is_finished() {
	let server = server();
	let (steps, notes) = planned(&server);
	save_journal(&server, steps, notes);
	ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.remove(KEYS[1])
		.unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	let notes: Vec<&str> = result["notes"]
		.as_array()
		.unwrap()
		.iter()
		.map(|note| note.as_str().unwrap())
		.collect();
	assert!(
		notes.iter().any(|note| note.contains(KEYS[1])),
		"no note for the revoked key: {notes:?}"
	);
	let revoked = result["steps"]
		.as_array()
		.unwrap()
		.iter()
		.find(|row| row["kind"] == "api-key" && row["item"] == KEYS[1])
		.expect("the revoked key's step is listed");
	assert_eq!(revoked["result"], "gone", "{result}");
	let rows = result["secrets"].as_array().unwrap();
	assert!(
		!rows.iter().any(|row| row["item"] == KEYS[1]),
		"a secret was handed over for a revoked credential: {result}"
	);
	let stored = ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.hash_of(KEYS[0])
		.expect("the first key is still there");
	assert_ne!(
		stored, server.key_hashes[0],
		"the first key kept its secret"
	);
	let secret = rows
		.iter()
		.find(|row| row["item"] == KEYS[0])
		.and_then(|row| row["secret"].as_str())
		.expect("the first key's new secret is handed over");
	assert_eq!(stored, crate::api::api_keys::sha256_hash(secret));
	account_reset(&server);
	assert!(!rotate_dir(&server).join("journal.json").exists());
}

#[test]
fn a_cut_run_whose_planned_srs_domain_was_removed_is_finished() {
	let server = server();
	let (steps, notes) = planned(&server);
	save_journal(&server, steps, notes);
	let text = std::fs::read_to_string(&server.config).unwrap();
	let entry = format!(
		"[[srs_domain]]\nname = 'example.org'\nsecret = '{}'\n",
		server.srs
	);
	assert!(text.contains(&entry), "the fixture writes its SRS entry");
	std::fs::write(&server.config, text.replace(&entry, "")).unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	let notes: Vec<&str> = result["notes"]
		.as_array()
		.unwrap()
		.iter()
		.map(|note| note.as_str().unwrap())
		.collect();
	assert!(
		notes.iter().any(|note| note.contains("example.org")),
		"no note for the removed domain: {notes:?}"
	);
	let rows = result["secrets"].as_array().unwrap();
	assert!(
		rows.iter().any(|row| row["kind"] == "webhook-secret"),
		"the rest of the run was not carried out: {result}"
	);
	account_reset(&server);
	assert!(!rotate_dir(&server).join("journal.json").exists());
}

#[test]
fn a_journal_with_every_step_done_is_finished_without_making_new_secrets() {
	let server = server();
	// The run printed its secrets and removed their file, and the journal was
	// left behind: the new credentials are in the stores already.
	let key_hash = crate::api::api_keys::sha256_hash(&random_secret());
	ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.rotate(KEYS[0], key_hash.clone())
		.unwrap();
	let app_hash = crate::smtp::auth::hash_password(&random_secret()).unwrap();
	AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.rotate(APP.0, APP.1, app_hash.clone())
		.unwrap();
	let mut key = Step::pending(Kind::ApiKey, KEYS[0], None);
	key.state = State::Done;
	key.intent = Some(Intent::Replace {
		old: Some(server.key_hashes[0].clone()),
		new: key_hash.clone(),
	});
	let mut app = Step::pending(Kind::AppPassword, APP.1, Some(APP.0));
	app.state = State::Done;
	app.intent = Some(Intent::Replace {
		old: Some(server.app_hash.clone()),
		new: app_hash.clone(),
	});
	save_journal(&server, vec![key, app], Vec::new());
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	assert_eq!(result["secrets"], serde_json::json!([]), "{result}");
	assert_eq!(
		ApiKeyStore::open(&server.data_dir)
			.unwrap()
			.hash_of(KEYS[0])
			.as_deref(),
		Some(key_hash.as_str()),
		"the API key was rotated again"
	);
	let stored = AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.for_account(APP.0)
		.iter()
		.find(|app| app.label == APP.1)
		.map(|app| app.hash.clone());
	assert_eq!(
		stored.as_deref(),
		Some(app_hash.as_str()),
		"the app password was rotated again"
	);
	assert!(!rotate_dir(&server).join("journal.json").exists());
}

/// A key and an app password revoked before a cut run are each skipped and
/// named once, and the rest of the run is finished.
#[test]
fn a_key_and_an_app_password_revoked_before_a_cut_run_are_each_skipped_and_named() {
	let server = server();
	let (steps, notes) = planned(&server);
	save_journal(&server, steps, notes);
	ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.remove(KEYS[1])
		.unwrap();
	AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.remove(APP.0, APP.1)
		.unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	let notes: Vec<&str> = result["notes"]
		.as_array()
		.unwrap()
		.iter()
		.map(|note| note.as_str().unwrap_or_default())
		.collect();
	for phrase in [
		"api-key panel no longer exists",
		"app-password alice@example.org phone no longer exists",
	] {
		let noted = notes.iter().filter(|note| note.contains(phrase)).count();
		assert_eq!(noted, 1, "{phrase:?} was noted {noted} times: {notes:?}");
	}
	let stored = ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.hash_of(KEYS[0])
		.expect("the first key is still there");
	assert_ne!(
		stored, server.key_hashes[0],
		"the first key was not rotated after the revoked ones"
	);
	assert!(!rotate_dir(&server).join("journal.json").exists());
}

/// An app password renamed after a cut run planned it is skipped and named,
/// and it keeps the hash it had.
#[test]
fn a_cut_run_whose_planned_app_password_was_renamed_is_skipped_and_named() {
	let server = server();
	let (steps, notes) = planned(&server);
	save_journal(&server, steps, notes);
	AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.rename(APP.0, APP.1, "phone-old")
		.unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	assert!(
		!rotate_dir(&server).join("journal.json").exists(),
		"the journal was not archived"
	);
	let stored = AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.for_account(APP.0)
		.iter()
		.find(|app| app.label == "phone-old")
		.map(|app| app.hash.clone());
	assert_eq!(
		stored.as_deref(),
		Some(server.app_hash.as_str()),
		"the renamed app password was rotated"
	);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	let named = result["notes"]
		.as_array()
		.unwrap()
		.iter()
		.any(|note| note.as_str().unwrap_or_default().contains(APP.1));
	assert!(named, "the renamed app password is not named: {result}");
}

/// An app password whose account was removed after a cut run planned it is
/// skipped and named, and the run is finished.
#[test]
fn a_cut_run_whose_planned_app_password_lost_its_account_is_skipped_and_named() {
	let server = server();
	let (steps, notes) = planned(&server);
	save_journal(&server, steps, notes);
	AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.remove_account(APP.0)
		.unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	assert!(!rotate_dir(&server).join("journal.json").exists());
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	let named = result["notes"]
		.as_array()
		.unwrap()
		.iter()
		.any(|note| note.as_str().unwrap_or_default().contains(APP.1));
	assert!(named, "the removed app password is not named: {result}");
}

#[test]
fn a_cut_run_resumed_after_a_sign_in_rehashed_an_app_password_moves_its_class() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let kept = random_secret();
	let new = crate::smtp::auth::hash_password(&kept).unwrap();
	let app = step_of(&mut steps, Kind::AppPassword, APP.1);
	let secret_key = app.secret_key();
	app.state = State::Prepared;
	app.intent = Some(Intent::Replace {
		old: Some(server.app_hash.clone()),
		new: new.clone(),
	});
	save_journal(&server, steps, notes);
	let dir = super::super::journal::dir(&server.data_dir);
	Secrets::open(&dir).unwrap().put(secret_key, kept).unwrap();
	// A sign-in rehashed the credential after the step was prepared, and its
	// class moved to the rehashed hash with it.
	let rehashed = crate::smtp::auth::hash_password(&random_secret()).unwrap();
	AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.rotate(APP.0, APP.1, rehashed.clone())
		.unwrap();
	update(&server.data_dir, |bindings| {
		bindings
			.credentials
			.insert(app_password_key(&rehashed), MailClass::Transactional);
	})
	.unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	let stored = AppPasswordStore::open(&server.data_dir)
		.unwrap()
		.for_account(APP.0)
		.iter()
		.find(|app| app.label == APP.1)
		.map(|app| app.hash.clone())
		.expect("the app password is still there");
	assert_eq!(stored, new);
	let credentials = load(&server.data_dir).unwrap().credentials;
	assert_eq!(
		credentials.get(&app_password_key(&stored)),
		Some(&MailClass::Transactional),
		"the class did not follow the app password to its new hash"
	);
	assert!(
		!credentials.contains_key(&app_password_key(&rehashed)),
		"the binding of the rehashed hash was kept"
	);
}

/// A key that a cut run stored without handing its secret over holds a hash
/// nobody has the secret of, so the resumed run rotates it again.
#[test]
fn a_prepared_key_that_landed_without_its_secret_is_rotated_again() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let lost = crate::api::api_keys::sha256_hash(&random_secret());
	ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.rotate(KEYS[0], lost.clone())
		.unwrap();
	let key = step_of(&mut steps, Kind::ApiKey, KEYS[0]);
	key.state = State::Prepared;
	key.intent = Some(Intent::Replace {
		old: Some(server.key_hashes[0].clone()),
		new: lost.clone(),
	});
	save_journal(&server, steps, notes);
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	let stored = ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.hash_of(KEYS[0])
		.expect("the key is still there");
	assert_ne!(
		stored, lost,
		"the key kept a hash nobody holds the secret of"
	);
}

/// A webhook secret lost by a cut run is made again, and its restart, which
/// the run had finished, runs once more for the new secret.
#[test]
fn a_lost_webhook_secret_is_made_again_and_restarts_the_service_once() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let hook = step_of(&mut steps, Kind::WebhookSecret, "");
	hook.state = State::Done;
	hook.intent = Some(Intent::Replace {
		old: None,
		new: crate::api::api_keys::sha256_hash(&random_secret()),
	});
	let restart = steps
		.iter_mut()
		.find(|step| step.kind == Kind::Restart)
		.expect("the restart was planned");
	restart.state = State::Done;
	save_journal(&server, steps, notes);
	// The run restarts the service only where there is a stack to restart;
	// without one it tells the operator to.
	let compose = crate::cli::init::compose_file_path(&server.data_dir);
	std::fs::create_dir_all(compose.parent().expect("a directory")).unwrap();
	std::fs::write(&compose, "").unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	assert_eq!(
		ran.restarts, 1,
		"the restart did not run once for the new secret"
	);
}

/// A lost webhook secret whose journal carries no restart step still gets one:
/// the running server reads the new secret only after the restart.
#[test]
fn a_lost_webhook_secret_in_a_journal_without_a_restart_step_restarts_the_service() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let hook = step_of(&mut steps, Kind::WebhookSecret, "");
	hook.state = State::Done;
	hook.intent = Some(Intent::Replace {
		old: None,
		new: crate::api::api_keys::sha256_hash(&random_secret()),
	});
	steps.retain(|step| step.kind != Kind::Restart);
	save_journal(&server, steps, notes);
	let compose = crate::cli::init::compose_file_path(&server.data_dir);
	std::fs::create_dir_all(compose.parent().expect("a directory")).unwrap();
	std::fs::write(&compose, "").unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	assert_eq!(
		ran.restarts, 1,
		"the new webhook secret was not followed by a restart"
	);
}

/// An SRS secret a cut run finished stays done when its key is missing from the
/// secrets file but the configuration holds it: nothing new is made for it.
#[test]
fn a_finished_srs_secret_missing_from_the_secrets_file_stays_done() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let srs = step_of(&mut steps, Kind::SrsSecret, "example.org");
	srs.state = State::Done;
	srs.intent = Some(Intent::Replace {
		old: None,
		new: digest(&server.srs),
	});
	save_journal(&server, steps, notes);
	let compose = crate::cli::init::compose_file_path(&server.data_dir);
	std::fs::create_dir_all(compose.parent().expect("a directory")).unwrap();
	std::fs::write(&compose, "").unwrap();
	let ran = run(&server.config, NOW + 60);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let result: Value = serde_json::from_str(&ran.out).unwrap();
	assert!(
		result["secrets"]
			.as_array()
			.unwrap()
			.iter()
			.all(|row| row["kind"] != "srs-secret"),
		"a new SRS secret was made: {result}"
	);
	let config = Config::load(&server.config).expect("the configuration loads");
	let srs = config.srs_domain("example.org").expect("the SRS entry");
	assert_eq!(srs.secret, server.srs, "the SRS secret was replaced");
	assert_eq!(srs.previous_secret, None, "the SRS secret was rotated");
}

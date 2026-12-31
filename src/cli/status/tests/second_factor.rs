//! The `second_factor` area warns of an account low on recovery codes.

use super::{Blocker, CheckArea, Ctx, RunHold, execute, run_areas};
use crate::config::Config;
use crate::directory_store::{AccountStore, DynamicAccount, issue_recovery_codes};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[test]
fn an_account_with_two_recovery_codes_left_is_warned_about() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = super::base::valid(dir.path());
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add bob");
	let secret = "JBSWY3DPEHPK3PXP";
	let codes = store
		.activate_totp_if(
			"bob",
			secret.to_string(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate")
		.codes;
	let report = || {
		let mut out = Vec::new();
		let _ = execute(&path, &[CheckArea::SecondFactor], true, false, &mut out);
		let value: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
		value["second_factor"].clone()
	};
	let ledger = store.factor_ledger();
	let spend = |code: &String| {
		let found = ledger
			.match_code(secret, code)
			.expect("read")
			.expect("a match");
		ledger.spend_code(secret, &found).expect("spent");
	};

	codes.iter().take(7).for_each(spend);
	assert_eq!(report()["status"], "ok", "three are left");
	spend(&codes[7]);
	let warned = report();
	assert_eq!(warned["status"], "warn", "{warned}");
	assert_eq!(warned["items"][0]["name"], "bob", "{warned}");

	std::fs::write(dir.path().join("second_factor.toml"), "not = [toml").expect("spoil");
	let unread = report();
	assert_eq!(unread["status"], "warn", "{unread}");
	assert_eq!(unread["items"][0]["name"], "second_factor.toml", "{unread}");
}

/// Give `bob` a second factor and its codes in the data directory `dir`, the
/// secret sealed by `crypto` when there is one.
fn enrol_bob(dir: &std::path::Path, crypto: Option<crate::storage::MessageCrypto>) {
	let store = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	let store = match crypto {
		Some(crypto) => store.with_crypto(crypto),
		None => store,
	};
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add bob");
	store
		.activate_totp_if(
			"bob",
			"JBSWY3DPEHPK3PXP".to_string(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");
}

/// A key file in `dir`, readable by its owner alone.
fn key_file(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
	use std::os::unix::fs::PermissionsExt;
	let path = dir.join(name);
	std::fs::write(
		&path,
		crate::storage::generate_key_base64().expect("csprng"),
	)
	.expect("key");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	path
}

fn storage_with(key: std::path::PathBuf) -> crate::config::Storage {
	crate::config::Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(key),
		..crate::config::Storage::default()
	}
}

/// Turn encryption on in the configuration at `path`, with the key at `key`.
fn encrypt_with(path: &std::path::Path, key: &std::path::Path) {
	let mut text = std::fs::read_to_string(path).expect("config");
	text.push_str(&format!(
		"[storage]\nencrypt_at_rest = true\nencryption_key_file = {:?}\n",
		key.display().to_string()
	));
	std::fs::write(path, text).expect("rewrite");
}

fn second_factor_report(path: &std::path::Path) -> serde_json::Value {
	let mut out = Vec::new();
	let _ = execute(path, &[CheckArea::SecondFactor], true, false, &mut out);
	let value: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
	value["second_factor"].clone()
}

#[test]
fn a_key_that_cannot_be_loaded_is_warned_about() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = super::base::valid(dir.path());
	enrol_bob(dir.path(), None);
	encrypt_with(&path, &dir.path().join("missing.key"));

	let report = second_factor_report(&path);

	assert_eq!(report["status"], "warn", "{report}");
	assert_eq!(report["items"][0]["name"], "encryption key", "{report}");
	assert_ne!(
		report["detail"], "no account is low on recovery codes",
		"{report}"
	);
}

#[test]
fn an_account_whose_secret_cannot_be_opened_is_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = super::base::valid(dir.path());
	let sealing = storage_with(key_file(dir.path(), "first.key"));
	let crypto = crate::storage::MessageCrypto::from_config(Some(&sealing)).expect("crypto");
	enrol_bob(dir.path(), Some(crypto));
	encrypt_with(&path, &key_file(dir.path(), "other.key"));

	let report = second_factor_report(&path);

	assert_eq!(report["status"], "warn", "{report}");
	assert_eq!(report["items"][0]["name"], "bob", "{report}");
	assert_eq!(
		report["items"].as_array().expect("items").len(),
		1,
		"{report}"
	);
}

#[test]
fn an_account_whose_stored_cost_is_out_of_bounds_is_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = super::base::valid(dir.path());
	enrol_bob(dir.path(), None);
	let records = dir.path().join("second_factor.toml");
	let kept = std::fs::read_to_string(&records).expect("kept");
	let line = kept
		.lines()
		.find(|line| line.starts_with("iterations"))
		.expect("iterations");
	std::fs::write(&records, kept.replace(line, "iterations = 4000000")).expect("rewrite");

	let report = second_factor_report(&path);

	assert_eq!(report["status"], "warn", "{report}");
	assert_eq!(report["items"][0]["name"], "bob", "{report}");
}

#[tokio::test(flavor = "current_thread")]
async fn second_factor_check_preserves_deadline() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = super::base::valid(dir.path());
	let config = Config::load_lenient(&path).expect("config");
	let blocker = Blocker::closed();
	let limit = Arc::new(tokio::sync::Semaphore::new(1));
	let permit = Arc::clone(&limit).acquire_owned().await.expect("permit");
	let hold = RunHold::blocked(
		permit,
		Some(Arc::clone(&blocker)),
		Some(Duration::from_millis(200)),
	);
	let ctx = Arc::new(Ctx::of(path, config, hold));
	let ticked = Arc::new(AtomicBool::new(false));
	let flag = Arc::clone(&ticked);
	tokio::spawn(async move {
		tokio::time::sleep(Duration::from_millis(50)).await;
		flag.store(true, Ordering::SeqCst);
	});
	let reports = run_areas(&[CheckArea::SecondFactor], Arc::clone(&ctx)).await;
	assert!(
		ticked.load(Ordering::SeqCst),
		"another task ran while the check was held"
	);
	let (_, report) = &reports[0];
	assert_eq!(report.status, crate::cli::status::report::Level::Fail);
	assert!(report.detail.contains("timed out"), "{}", report.detail);
	blocker.entered(1).await;
	assert_eq!(
		limit.available_permits(),
		0,
		"the place is taken while the check runs"
	);
	blocker.open();
	blocker.left(1).await;
	drop(ctx);
	assert_eq!(
		limit.available_permits(),
		1,
		"the place is given back when the check returns"
	);
}

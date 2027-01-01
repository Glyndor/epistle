//! `epistle account 2fa enroll` and `2fa recovery regenerate`.

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
use crate::cli::account::{
	commit_recovery_regenerate, two_factor_disable, two_factor_enroll,
	two_factor_recovery_regenerate,
};
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::smtp::auth::tests::base::{fixture_password, hash};

const SECRET: &str = "JBSWY3DPEHPK3PXP";

fn open_store(data_dir: &Path) -> AccountStore {
	AccountStore::open(
		data_dir,
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store")
}

fn add_bob(store: &AccountStore) {
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add bob");
}

fn store_with_bob(data_dir: &Path) -> AccountStore {
	let store = open_store(data_dir);
	add_bob(&store);
	store
}

fn current_code() -> String {
	let key = crate::totp::decode_base32_secret(SECRET).expect("base32");
	format!("{:06}", crate::totp::totp(&key, crate::limits::epoch_now()))
}

#[test]
fn enroll_puts_the_factor_in_force_only_after_its_first_code() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let enrolled = || {
		open_store(dir.path())
			.dynamic_account("bob")
			.expect("bob")
			.totp_secret
			.is_some()
	};

	let mut out = Vec::new();
	let code = two_factor_enroll(
		&store,
		"bob",
		"example.org",
		SECRET,
		|| Some("not a code".to_string()),
		&mut out,
		false,
	);
	assert_ne!(code, ExitCode::SUCCESS);
	assert!(!enrolled(), "enrolled without a code");

	let mut out = Vec::new();
	let code = two_factor_enroll(
		&store,
		"bob",
		"example.org",
		SECRET,
		|| Some(current_code()),
		&mut out,
		false,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(enrolled());
	let printed = String::from_utf8(out).expect("utf-8");
	assert!(printed.starts_with("otpauth://totp/example.org:bob?"));
	// The URI, the heading and the ten codes.
	assert_eq!(printed.lines().count(), 12);
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
}

#[test]
fn recovery_regenerate_asks_before_it_replaces_the_codes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol");
	let mut config = tempfile::NamedTempFile::new().expect("config file");
	use std::io::Write as _;
	write!(
		config,
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n",
		dir.path()
	)
	.expect("write config");
	let run = |tail: &[&str]| {
		let mut argv = vec![
			"epistle",
			"account",
			"--config",
			config.path().to_str().expect("utf8 path"),
			"2fa",
			"recovery",
			"regenerate",
			"bob",
		];
		argv.extend_from_slice(tail);
		Cli::try_parse_from(argv).expect("parses").run()
	};

	assert_eq!(run(&[]), ExitCode::from(2));
	assert_eq!(store.recovery_codes("bob").expect("read"), None);
	assert_eq!(run(&["--yes"]), ExitCode::SUCCESS);
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
}

#[test]
fn disable_says_when_the_records_of_an_unreadable_secret_stay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	// Sealed, and there is no key to open it with.
	store
		.set_totp("bob", Some("enc:v1:AAAA".to_string()))
		.expect("enrol");

	let mut out = Vec::new();
	let code = two_factor_disable(&store, "bob", true, &mut out, true);

	assert_eq!(code, ExitCode::SUCCESS);
	let value: serde_json::Value = serde_json::from_slice(&out).expect("json");
	assert_eq!(value["records_removed"], false, "{value}");
}

#[test]
fn enroll_writes_nothing_into_an_account_that_replaced_the_one_it_started_with() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());

	let mut out = Vec::new();
	let code = two_factor_enroll(
		&store,
		"bob",
		"example.org",
		SECRET,
		|| {
			// The bob the command started with is deleted and created again
			// while the command waits for its code.
			store.remove("bob").expect("remove bob");
			add_bob(&store);
			Some(current_code())
		},
		&mut out,
		false,
	);

	assert_eq!(code, ExitCode::from(2));
	let new_bob = store.dynamic_account("bob").expect("bob");
	assert_eq!(new_bob.totp_secret, None, "the new account got a factor");
	assert_eq!(store.recovery_codes("bob").expect("read"), None);
}

#[test]
fn recovery_regenerate_writes_nothing_into_an_account_that_replaced_the_one_it_started_with() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol");
	// The state the command read before it waited.
	let started = store.dynamic_account("bob").expect("bob");
	store.remove("bob").expect("remove bob");
	add_bob(&store);
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol the new bob");

	let mut out = Vec::new();
	let code = commit_recovery_regenerate(&store, "bob", &started, &mut out, false);

	assert_eq!(code, ExitCode::from(2));
	assert_eq!(store.recovery_codes("bob").expect("read"), None);
}

#[test]
fn recovery_regenerate_works_when_the_account_is_unchanged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol");
	let started = store.dynamic_account("bob").expect("bob");

	let mut out = Vec::new();
	let code = commit_recovery_regenerate(&store, "bob", &started, &mut out, false);

	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
}

/// The audit events among `events`: the ones that carry an `event` field.
fn audit_of(
	events: &[crate::cli::trace::capture::CapturedEvent],
) -> Vec<&crate::cli::trace::capture::CapturedEvent> {
	events
		.iter()
		.filter(|event| event.fields.contains_key("event"))
		.collect()
}

#[test]
fn enroll_with_json_keeps_the_uri_off_stdout() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());

	let mut out = Vec::new();
	let code = two_factor_enroll(
		&store,
		"bob",
		"example.org",
		SECRET,
		|| Some(current_code()),
		&mut out,
		true,
	);

	assert_eq!(code, ExitCode::SUCCESS);
	let text = String::from_utf8(out).expect("utf-8");
	assert!(
		!text.contains("otpauth://"),
		"the URI reached stdout: {text}"
	);
	let value: serde_json::Value = serde_json::from_str(&text).expect("one JSON object");
	assert_eq!(value["action"], "2fa enroll");
	assert_eq!(value["enrolled"], true);
	assert_eq!(value["recovery_codes"].as_array().map(Vec::len), Some(10));
}

#[test]
fn a_regeneration_writes_the_recovery_codes_audit_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol");
	let started = store.dynamic_account("bob").expect("bob");

	let mut out = Vec::new();
	let mut code = None;
	let events = crate::cli::trace::capture::run_with_capture(|| {
		code = Some(commit_recovery_regenerate(
			&store, "bob", &started, &mut out, false,
		));
	});

	assert_eq!(code, Some(ExitCode::SUCCESS));
	let audit = audit_of(&events);
	assert_eq!(audit.len(), 1, "one audit event: {audit:?}");
	let event = audit[0];
	assert_eq!(
		event.fields["event"],
		"account.totp_recovery_codes_replaced"
	);
	assert_eq!(event.fields["source"], "cli");
	assert_eq!(
		event.fields["account"],
		crate::log_id::of(&store.account_id("bob").expect("identifier"))
	);
}

#[test]
fn recovery_regenerate_with_json_prints_one_object() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol");

	let mut out = Vec::new();
	let code = two_factor_recovery_regenerate(&store, "bob", true, &mut out, true);

	assert_eq!(code, ExitCode::SUCCESS);
	let text = String::from_utf8(out).expect("utf-8");
	let value: serde_json::Value = serde_json::from_str(&text).expect("one JSON object");
	assert_eq!(value["action"], "2fa recovery regenerate");
	let codes = value["recovery_codes"].as_array().expect("codes");
	assert_eq!(codes.len(), 10);
	for code in codes {
		let code = code.as_str().expect("code text");
		assert!(
			!text.lines().any(|line| line.trim() == code),
			"a bare code line in the JSON output"
		);
	}
}

#[test]
fn enroll_without_a_code_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());

	let mut out = Vec::new();
	let code = two_factor_enroll(
		&store,
		"bob",
		"example.org",
		SECRET,
		|| None,
		&mut out,
		false,
	);

	assert_eq!(code, ExitCode::from(2));
	assert_eq!(
		store.dynamic_account("bob").expect("bob").totp_secret,
		None,
		"a factor was put in force without a code"
	);
	assert_eq!(store.recovery_codes("bob").expect("read"), None);
}

#[test]
fn recovery_regenerate_refuses_an_account_without_a_second_factor() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());

	let mut out = Vec::new();
	let code = two_factor_recovery_regenerate(&store, "bob", true, &mut out, false);

	assert_eq!(code, ExitCode::from(2));
	assert_eq!(store.recovery_codes("bob").expect("read"), None);
}

#[test]
fn enroll_refuses_when_the_records_cannot_be_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	// Another holder keeps the lock of the second factor records.
	let lock_path = crate::storage::locked::lock_path(
		&dir.path().join(crate::directory_store::SECOND_FACTOR_FILE),
	);
	let _held = crate::storage::lock::FileLock::try_acquire(&lock_path)
		.expect("lock file")
		.expect("lock taken");

	let mut out = Vec::new();
	let code = two_factor_enroll(
		&store,
		"bob",
		"example.org",
		SECRET,
		|| Some(current_code()),
		&mut out,
		false,
	);

	assert_eq!(code, ExitCode::FAILURE);
	let printed = String::from_utf8(out).expect("utf-8");
	assert!(
		!printed
			.lines()
			.any(|line| line.len() == 6 && line.chars().all(|c| c.is_ascii_digit())),
		"a code was printed: {printed}"
	);
	assert_eq!(
		store.dynamic_account("bob").expect("bob").totp_secret,
		None,
		"the factor was put in force"
	);
}

#[test]
fn an_enrolment_writes_the_totp_enrolled_audit_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());

	let mut out = Vec::new();
	let mut code = None;
	let events = crate::cli::trace::capture::run_with_capture(|| {
		code = Some(two_factor_enroll(
			&store,
			"bob",
			"example.org",
			SECRET,
			|| Some(current_code()),
			&mut out,
			false,
		));
	});

	assert_eq!(code, Some(ExitCode::SUCCESS));
	let audit = audit_of(&events);
	assert_eq!(audit.len(), 1, "one audit event: {audit:?}");
	assert_eq!(audit[0].fields["event"], "account.totp_enrolled");
	assert_eq!(audit[0].fields["source"], "cli");
	assert_eq!(
		audit[0].fields["account"],
		crate::log_id::of(&store.account_id("bob").expect("identifier"))
	);
}

#[test]
fn a_disable_writes_the_totp_disabled_audit_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.set_totp("bob", Some(SECRET.to_string()))
		.expect("enrol");

	let mut out = Vec::new();
	let mut code = None;
	let events = crate::cli::trace::capture::run_with_capture(|| {
		code = Some(two_factor_disable(&store, "bob", true, &mut out, true));
	});

	assert_eq!(code, Some(ExitCode::SUCCESS));
	let audit = audit_of(&events);
	assert_eq!(audit.len(), 1, "one audit event: {audit:?}");
	assert_eq!(audit[0].fields["event"], "account.totp_disabled");
	assert_eq!(audit[0].fields["source"], "cli");
}

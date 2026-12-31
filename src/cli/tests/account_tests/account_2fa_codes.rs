//! `epistle account 2fa enroll` and `2fa recovery regenerate`.

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
use crate::cli::account::{commit_recovery_regenerate, two_factor_disable, two_factor_enroll};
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

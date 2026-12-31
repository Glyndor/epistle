//! A second factor that could not be judged. A right password with a code that
//! is right by computation is a temporary refusal: it counts for no ban and no
//! lockout, and it uses up no recovery code and no time step. A recovery code
//! whose records cannot be read is refused, and a right password before it
//! counts for no ban either.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use super::Directory;
use crate::antispam::bans::BanPolicy;
use crate::antispam::bans::tests::base::FakeBanStore;
use crate::config::Protocol;
use crate::directory_store::{
	AccountStore, DynamicAccount, SECOND_FACTOR_FILE, issue_recovery_codes,
};
use crate::smtp::auth::tests::base::{fixture_password, hash};
use crate::smtp::directory::hash_gate::Verdict;
use crate::storage::lock::FileLock;
use crate::storage::locked::lock_path;
use crate::test_support::fixtures;

const CLIENT: &str = "203.0.113.5";

/// `bob` with a second factor in force, the directory that judges him, the
/// ban store that counts his failures and the ten recovery codes.
fn enrolled(dir: &Path) -> (AccountStore, Directory, FakeBanStore, String, Vec<String>) {
	let store = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		Default::default(),
		Vec::new(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add bob");
	let secret = crate::totp::encode_base32(&fixtures::bytes::<20>());
	let codes = store
		.activate_totp_if(
			"bob",
			secret.clone(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate")
		.codes;
	let bans = FakeBanStore::new(BanPolicy::default());
	let directory = Directory::new(
		["example.org".to_string()],
		[("bob@example.org".to_string(), "bob".to_string())],
	)
	.with_password_hashes([("bob".to_string(), hash(fixture_password()))])
	.with_totp([("bob".to_string(), secret.clone())])
	.with_factor_ledger(store.factor_ledger())
	.with_ban_store(Arc::new(bans.clone()));
	(store, directory, bans, secret, codes)
}

/// The right password followed by `tail`, from the client [`CLIENT`].
fn attempt(directory: &Directory, tail: &str) -> Verdict {
	let ip: IpAddr = CLIENT.parse().expect("address");
	directory.authenticate_verdict(
		"bob",
		&format!("{}{tail}", fixture_password()),
		Some(ip),
		Protocol::Imaps,
	)
}

/// The TOTP code of `secret` for the current time.
fn totp_now(secret: &str) -> String {
	let key = crate::totp::decode_base32_secret(secret).expect("base32");
	format!("{:06}", crate::totp::totp(&key, crate::limits::epoch_now()))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_code_the_ledger_could_not_judge_is_temporary_and_is_not_spent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, directory, bans, _secret, codes) = enrolled(dir.path());
	let before = store.recovery_codes("bob").expect("read");
	let held = FileLock::try_acquire(&lock_path(&dir.path().join(SECOND_FACTOR_FILE)))
		.expect("the lock file")
		.expect("hold the ledger lock");
	assert_eq!(attempt(&directory, &codes[0]), Verdict::Busy);
	drop(held);
	assert!(
		bans.failure_shape().is_empty(),
		"a sign-in that was not judged counts for no ban: {:?}",
		bans.failure_shape()
	);
	assert_eq!(store.recovery_codes("bob").expect("read"), before);
	assert!(
		matches!(attempt(&directory, &codes[0]), Verdict::Admitted { .. }),
		"the same recovery code still opens the account once the lock is free"
	);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_totp_code_the_ledger_could_not_judge_is_temporary_and_the_step_is_still_open() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_store, directory, bans, secret, _codes) = enrolled(dir.path());
	let code = totp_now(&secret);
	let held = FileLock::try_acquire(&lock_path(&dir.path().join(SECOND_FACTOR_FILE)))
		.expect("the lock file")
		.expect("hold the ledger lock");
	assert_eq!(attempt(&directory, &code), Verdict::Busy);
	drop(held);
	assert!(
		bans.failure_shape().is_empty(),
		"a sign-in that was not judged counts for no ban: {:?}",
		bans.failure_shape()
	);
	assert!(
		matches!(attempt(&directory, &code), Verdict::Admitted { .. }),
		"the time step was not used up by the sign-in that was not judged"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_factor_left_undecided_is_written_as_auth_busy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_store, directory, _bans, _secret, codes) = enrolled(dir.path());
	let held = FileLock::try_acquire(&lock_path(&dir.path().join(SECOND_FACTOR_FILE)))
		.expect("the lock file")
		.expect("hold the ledger lock");
	let mut verdict = None;
	let events = crate::cli::trace::capture::run_with_capture(|| {
		verdict = Some(attempt(&directory, &codes[0]));
	});
	drop(held);
	assert_eq!(verdict, Some(Verdict::Busy));
	let busy: Vec<_> = events
		.iter()
		.filter(|event| {
			event
				.fields
				.get("event")
				.is_some_and(|name| name.contains("auth.busy"))
		})
		.collect();
	assert_eq!(busy.len(), 1, "one auth.busy for the undecided sign-in");
	assert!(
		busy[0]
			.fields
			.get("reason")
			.is_some_and(|reason| reason.contains("second_factor")),
		"the event names the second factor as the busy part"
	);
}

/// The two ways the records can be there and give no answer.
fn break_records(path: &Path, as_directory: bool) {
	if as_directory {
		std::fs::remove_file(path).expect("remove");
		std::fs::create_dir(path).expect("a directory in its place");
	} else {
		std::fs::write(path, "not = [ toml").expect("damage");
	}
}

/// Six digits that are the code of no time step near the current one.
fn wrong_digits(secret: &str) -> String {
	let key = crate::totp::decode_base32_secret(secret).expect("base32");
	let now = crate::limits::epoch_now();
	let near: Vec<String> = [now - 60, now - 30, now, now + 30, now + 60]
		.iter()
		.map(|at| format!("{:06}", crate::totp::totp(&key, *at)))
		.collect();
	(0..)
		.map(|number| format!("{number:06}"))
		.find(|code| !near.contains(code))
		.expect("a code outside the window")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_code_with_unreadable_records_is_temporary_and_a_recovery_code_is_refused() {
	for as_directory in [false, true] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (_store, directory, bans, secret, codes) = enrolled(dir.path());
		let path = dir.path().join(SECOND_FACTOR_FILE);
		let kept = std::fs::read(&path).expect("records");
		break_records(&path, as_directory);
		let code = totp_now(&secret);
		assert_eq!(attempt(&directory, &code), Verdict::Busy, "{as_directory}");
		assert_eq!(
			attempt(&directory, &codes[0]),
			Verdict::Refused,
			"{as_directory}"
		);
		assert!(
			bans.failure_shape().is_empty(),
			"{:?}",
			bans.failure_shape()
		);
		if as_directory {
			std::fs::remove_dir(&path).expect("remove");
		}
		std::fs::write(&path, kept).expect("restore");
		for tail in [&code, &codes[0]] {
			assert!(matches!(
				attempt(&directory, tail),
				Verdict::Admitted { .. }
			));
		}
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_is_refused_with_a_strike_while_the_records_cannot_be_read() {
	for as_directory in [false, true] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (_store, directory, bans, secret, _codes) = enrolled(dir.path());
		break_records(&dir.path().join(SECOND_FACTOR_FILE), as_directory);
		assert_eq!(
			attempt(&directory, &wrong_digits(&secret)),
			Verdict::Refused,
			"{as_directory}"
		);
		let strikes = bans.failure_shape();
		assert!(
			!strikes.is_empty() && strikes.iter().all(|(_, count)| *count == 1),
			"one strike each: {strikes:?}"
		);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_is_refused_like_an_unknown_login_while_the_records_cannot_be_read() {
	for (as_directory, recovery) in [(false, false), (false, true), (true, false), (true, true)] {
		let judged = |login: &str| {
			let dir = tempfile::tempdir().expect("tempdir");
			let (_store, directory, bans, secret, codes) = enrolled(dir.path());
			let tail = if recovery {
				codes[0].clone()
			} else {
				totp_now(&secret)
			};
			break_records(&dir.path().join(SECOND_FACTOR_FILE), as_directory);
			let verdict = directory.authenticate_verdict(
				login,
				&format!("{}{tail}", fixtures::second_password()),
				Some(CLIENT.parse().expect("address")),
				Protocol::Imaps,
			);
			(verdict, bans.failure_shape())
		};
		let known = judged("bob");
		assert_eq!(known.0, Verdict::Refused, "{as_directory} {recovery}");
		assert!(
			!known.1.is_empty() && known.1.iter().all(|(_, count)| *count == 1),
			"one strike each: {:?}",
			known.1
		);
		assert_eq!(known, judged("nobody"), "{as_directory} {recovery}");
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_whose_spending_was_not_written_stays_usable() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_store, directory, bans, secret, codes) = enrolled(dir.path());
	for tail in [&totp_now(&secret), &codes[0]] {
		crate::storage::FAIL_NEXT_RENAME.with(|fail| fail.set(true));
		assert_eq!(attempt(&directory, tail), Verdict::Busy);
		assert!(
			bans.failure_shape().is_empty(),
			"{:?}",
			bans.failure_shape()
		);
		assert!(matches!(
			attempt(&directory, tail),
			Verdict::Admitted { .. }
		));
	}
}

/// A write that is in place and could not be made durable spends the code: the
/// sign-in is admitted and counts for no ban.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_spent_by_a_write_that_was_not_synced_admits_without_a_strike() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, directory, bans, secret, codes) = enrolled(dir.path());
	for tail in [&totp_now(&secret), &codes[0]] {
		crate::storage::FAIL_DIR_SYNC_OF.with(|fail| fail.set(Some(SECOND_FACTOR_FILE)));
		assert!(matches!(
			attempt(&directory, tail),
			Verdict::Admitted { .. }
		));
		assert!(
			bans.failure_shape().is_empty(),
			"{:?}",
			bans.failure_shape()
		);
		assert!(
			crate::storage::FAIL_DIR_SYNC_OF
				.with(|fail| fail.get())
				.is_none(),
			"the write that failed to sync happened"
		);
	}
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((9, 1)));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_password_signs_in_while_the_records_cannot_be_read() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_store, directory, _bans, _secret, _codes) = enrolled(dir.path());
	let app = fixtures::second_password();
	let directory = directory.with_app_passwords([(
		"bob".to_string(),
		crate::directory_store::AppPassword {
			number: 0,
			rotated_from: 0,
			label: "phone".to_string(),
			hash: hash(app),
			expires_at: None,
			ip_cidr: None,
			save_sent: None,
			account_id: None,
			created_at: None,
			protocols: None,
		},
	)]);
	break_records(&dir.path().join(SECOND_FACTOR_FILE), false);
	assert!(matches!(
		directory.authenticate_verdict("bob", app, None, Protocol::Imaps),
		Verdict::Admitted { .. }
	));
}

//! Recovery codes: shown once, kept hashed, each good for one sign-in.

use super::*;
use crate::antispam::bans::BanPolicy;
use crate::antispam::bans::tests::base::FakeBanStore;
use crate::directory_store::{StoreError, issue_recovery_codes, split_recovery_code};
use crate::storage::lock::FileLock;
use crate::storage::locked::lock_path;

/// `bob` with a factor in force and its recovery codes.
fn enrolled(dir: &Path) -> (AccountStore, String, Vec<String>) {
	let store = store_with_bob(dir);
	let secret = secret();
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
	(store, secret, codes)
}

#[test]
fn a_set_holds_ten_codes_of_eighty_bits_kept_only_as_hashes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_store, _, codes) = enrolled(dir.path());
	assert_eq!(codes.len(), 10);
	let kept = std::fs::read_to_string(dir.path().join(super::super::FILE_NAME)).expect("kept");
	for code in &codes {
		let typed = format!("password{code}");
		assert_eq!(
			split_recovery_code(&typed),
			Some(("password", code.as_str()))
		);
		let bits = code.chars().filter(|c| *c != '-').count() * 5;
		assert_eq!(bits, 80);
		assert!(!kept.contains(code.as_str()), "a code is kept in clear");
	}
	assert!(kept.contains("$argon2id$"));
}

#[test]
fn only_the_written_shape_is_taken_for_a_code() {
	assert_eq!(split_recovery_code("abcdefghijklmnop"), None);
	assert_eq!(split_recovery_code("abcd-efgh-ijkl-mn0p"), None);
	assert_eq!(
		split_recovery_code("pä abcd-efgh-ijkl-mnop"),
		Some(("pä ", "abcd-efgh-ijkl-mnop"))
	);
	assert_eq!(split_recovery_code("ä-efgh-ijkl-mnopqr"), None);
}

#[test]
fn each_code_signs_in_once_until_none_is_left() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, codes) = enrolled(dir.path());
	for (used, code) in codes.iter().enumerate() {
		assert!(signs_in(&store, code, Protocol::Imaps), "code {used}");
		assert!(
			!signs_in(&store, code, Protocol::Imaps),
			"code {used} again"
		);
		assert_eq!(
			store.recovery_codes("bob").expect("read"),
			Some((9 - used, used as u32 + 1))
		);
	}
}

#[test]
fn a_code_signs_in_over_the_api_in_capitals_and_not_over_webdav() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, codes) = enrolled(dir.path());
	assert!(!signs_in(&store, &codes[0], Protocol::WebDav));
	assert!(signs_in(
		&store,
		&codes[0].to_ascii_uppercase(),
		Protocol::Api
	));
}

#[test]
fn a_protocol_closed_to_the_account_does_not_use_a_code_up() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, codes) = enrolled(dir.path());
	store
		.set_allowed_protocols("bob", Some(vec![Protocol::Api]))
		.expect("restrict");
	assert!(!signs_in(&store, &codes[0], Protocol::Imaps));
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	assert!(signs_in(&store, &codes[0], Protocol::Api));
}

#[test]
fn of_many_uses_of_one_code_at_once_one_wins() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, secret, codes) = enrolled(dir.path());
	let ledger = store.factor_ledger();
	let found = ledger
		.match_code(&secret, &codes[0])
		.expect("read")
		.expect("a match");
	let wins: usize = std::thread::scope(|scope| {
		let uses: Vec<_> = (0..8)
			.map(|_| {
				scope.spawn(|| {
					ledger
						.spend_code(&secret, &found)
						.expect("records")
						.is_some()
				})
			})
			.collect();
		uses.into_iter()
			.map(|one| usize::from(one.join().expect("thread")))
			.sum()
	});
	assert_eq!(wins, 1);
}

#[test]
fn a_new_set_ends_the_old_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, old) = enrolled(dir.path());
	let new = store
		.replace_recovery_codes_if("bob", issue_recovery_codes().expect("codes"), |_| true)
		.expect("replace")
		.codes;
	assert!(!signs_in(&store, &old[0], Protocol::Imaps));
	assert!(signs_in(&store, &new[0], Protocol::Imaps));
}

#[test]
fn removing_the_factor_or_resetting_the_credentials_removes_the_codes() {
	for reset in [false, true] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (store, secret, _) = enrolled(dir.path());
		assert!(
			store
				.factor_ledger()
				.codes(&secret)
				.expect("read")
				.is_some()
		);
		if reset {
			let account = store.dynamic_account("bob").expect("bob");
			store
				.reset_credentials(
					&[crate::directory_store::ResetTarget {
						name: "bob".to_string(),
						digest: crate::directory_store::credential_reset::hash_digest(
							&account.password_hash,
						),
					}],
					&hash(fixtures::second_password()),
				)
				.expect("reset");
		} else {
			store.set_totp("bob", None).expect("disable");
		}
		let left = store.factor_ledger().codes(&secret).expect("read");
		assert_eq!(left, None, "reset: {reset}");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_used_code_counts_toward_a_ban_as_a_wrong_password_does() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, codes) = enrolled(dir.path());
	let bans = FakeBanStore::new(BanPolicy::default());
	let store = store.with_ban_store(std::sync::Arc::new(bans.clone()));
	assert!(signs_in(&store, &codes[0], Protocol::Imaps));
	assert_eq!(bans.failure_count("account:bob", 0), 0);
	assert!(!signs_in(&store, &codes[0], Protocol::Imaps));
	assert_eq!(bans.failure_count("account:bob", 0), 1);
}

#[test]
fn two_confirmations_of_one_secret_at_once_one_wins_and_only_its_records_stay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let marker = store.dynamic("bob").expect("bob").credential_marker();
	let secret = secret();
	let first = issue_recovery_codes().expect("codes");
	let second = issue_recovery_codes().expect("codes");
	let (first_codes, second_codes) = (first.codes.clone(), second.codes.clone());
	let start = std::sync::Barrier::new(2);
	let (a, b) = std::thread::scope(|scope| {
		let a = scope.spawn(|| {
			start.wait();
			store.activate_totp_if("bob", secret.clone(), 1, first, |now| {
				now.credential_marker() == marker
			})
		});
		let b = scope.spawn(|| {
			start.wait();
			store.activate_totp_if("bob", secret.clone(), 1, second, |now| {
				now.credential_marker() == marker
			})
		});
		(a.join().expect("thread"), b.join().expect("thread"))
	});
	let (winner, loser) = match (a, b) {
		(Ok(new), Err(StoreError::NotFound(_))) => (new.codes, second_codes),
		(Err(StoreError::NotFound(_)), Ok(new)) => (new.codes, first_codes),
		other => panic!("exactly one confirmation must win: {other:?}"),
	};
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	assert!(signs_in(&store, &winner[0], Protocol::Imaps));
	assert!(!signs_in(&store, &loser[0], Protocol::Imaps));
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((9, 1)));
	assert!(!store.factor_ledger().is_fresh(&secret, 1).expect("read"));
}

#[test]
fn a_failed_write_of_new_recovery_codes_leaves_the_old_ones_valid() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _secret, codes) = enrolled(dir.path());
	crate::storage::FAIL_NEXT_RENAME.with(|fail| fail.set(true));
	let refused =
		store.replace_recovery_codes_if("bob", issue_recovery_codes().expect("codes"), |_| true);
	assert!(matches!(refused, Err(StoreError::Io(_))), "{refused:?}");
	assert!(signs_in(&store, &codes[0], Protocol::Imaps));
}

#[test]
fn a_held_ledger_lock_ends_the_call_in_time_and_other_requests_go_on() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _secret, codes) = enrolled(dir.path());
	store
		.add(DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add carol");
	let ledger_path = dir.path().join(crate::directory_store::SECOND_FACTOR_FILE);
	let lock_file = lock_path(&ledger_path);
	let held = FileLock::acquire(&lock_file).expect("hold the ledger lock");
	let issued = issue_recovery_codes().expect("codes");
	let refused_before = crate::storage::lock::refused::refused_attempts(&lock_file);
	let carol = fixture_password().to_string();
	let started = std::time::Instant::now();
	let (answer, waited) = std::thread::scope(|scope| {
		let call = scope.spawn(|| store.replace_recovery_codes_if("bob", issued, |_| true));
		// The call is waiting once its attempts at the held lock are refused.
		let mut waiting = false;
		for _ in 0..18_000 {
			if crate::storage::lock::refused::refused_attempts(&lock_file) > refused_before {
				waiting = true;
				break;
			}
			std::thread::sleep(std::time::Duration::from_millis(10));
		}
		assert!(waiting, "the call never reached the ledger lock");
		// Other requests are answered while the call waits for the lock.
		assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
		assert!(
			store
				.handle()
				.current()
				.authenticate("carol", &carol, Protocol::Imaps)
				.is_some()
		);
		assert!(
			!call.is_finished(),
			"the call answered before the lock was let go"
		);
		// The lock is still held when the call answers: the busy answer cannot
		// come from a release.
		let answer = call.join().expect("thread");
		(answer, started.elapsed())
	});
	drop(held);
	match answer {
		Err(StoreError::Io(error)) => assert_eq!(error.kind(), std::io::ErrorKind::TimedOut),
		other => panic!("the busy ledger must end the call: {other:?}"),
	}
	// A generous upper bound: five times the five-second ledger wait.
	assert!(waited < std::time::Duration::from_secs(25), "{waited:?}");
	assert!(signs_in(&store, &codes[0], Protocol::Imaps));
}

#[test]
fn new_codes_are_refused_for_an_account_another_process_moved() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (stale, _secret, codes) = enrolled(dir.path());
	open(dir.path())
		.add_address_if("bob", "bobby@example.org", |_| true)
		.expect("add an address elsewhere");

	let refused =
		stale.replace_recovery_codes_if("bob", issue_recovery_codes().expect("codes"), |account| {
			account.addresses == ["bob@example.org"]
		});

	assert!(
		matches!(refused, Err(StoreError::NotFound(_))),
		"{refused:?}"
	);
	assert!(signs_in(&stale, &codes[0], Protocol::Imaps));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waits_for_the_ledger_do_not_hold_the_async_workers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _secret, _codes) = enrolled(dir.path());
	let store = std::sync::Arc::new(store);
	let ledger_path = dir.path().join(crate::directory_store::SECOND_FACTOR_FILE);
	let held = FileLock::acquire(&lock_path(&ledger_path)).expect("hold the ledger lock");
	let (entered, mut waiting) = tokio::sync::mpsc::channel(2);
	let calls: Vec<_> = (0..2)
		.map(|_| {
			let (store, entered) = (store.clone(), entered.clone());
			tokio::spawn(async move {
				entered.send(()).await.expect("announce");
				let issued = issue_recovery_codes().expect("codes");
				store.replace_recovery_codes_if("bob", issued, |_| true)
			})
		})
		.collect();
	for _ in 0..2 {
		waiting.recv().await.expect("both calls started");
	}

	// Runs while both calls wait: neither has given up yet.
	let other = tokio::spawn(async {}).await;
	let still_waiting = calls.iter().all(|call| !call.is_finished());

	other.expect("other work");
	assert!(still_waiting);
	for call in calls {
		let refused = call.await.expect("join");
		assert!(matches!(refused, Err(StoreError::Io(_))), "{refused:?}");
	}
	drop(held);
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
}

#[test]
fn a_recovery_code_is_judged_only_behind_the_right_password() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, codes) = enrolled(dir.path());
	let directory = store.handle().current();
	for typed in [
		format!("{}{}", fixtures::wrong_password(), codes[0]),
		codes[0].clone(),
	] {
		assert!(
			directory
				.authenticate("bob", &typed, Protocol::Imaps)
				.is_none()
		);
		assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	}
}

#[test]
fn a_code_found_before_the_set_was_replaced_is_refused_and_the_new_set_stands() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, secret, old) = enrolled(dir.path());
	let ledger = store.factor_ledger();
	let found = ledger
		.match_code(&secret, &old[0])
		.expect("read")
		.expect("a match");

	let new = store
		.replace_recovery_codes_if("bob", issue_recovery_codes().expect("codes"), |_| true)
		.expect("replace")
		.codes;

	assert_eq!(ledger.spend_code(&secret, &found).expect("records"), None);
	assert_eq!(store.recovery_codes("bob").expect("read"), Some((10, 0)));
	assert!(signs_in(&store, &new[0], Protocol::Imaps));
}

#[test]
fn a_new_set_keeps_the_time_step_that_was_used() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	let step = crate::limits::epoch_now() / 30;
	let key = crate::totp::decode_base32_secret(&secret).expect("base32");
	let used = format!("{:06}", crate::totp::totp(&key, step * 30));
	store
		.activate_totp_if(
			"bob",
			secret.clone(),
			step,
			crate::directory_store::issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");
	assert!(!signs_in(&store, &used, Protocol::Imaps));
	store
		.replace_recovery_codes_if(
			"bob",
			crate::directory_store::issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("replace");
	assert!(
		!signs_in(&store, &used, Protocol::Imaps),
		"the replaced set reopened the step that was used"
	);
}

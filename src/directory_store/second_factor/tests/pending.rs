//! A secret that waits changes nothing, serves one confirmation and expires.

use super::*;
use crate::directory_store::issue_recovery_codes;

#[test]
fn a_waiting_secret_survives_a_restart_and_is_taken_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	store
		.begin_totp("bob", &secret, "marker".to_string(), None)
		.expect("begin");
	assert!(signs_in(&store, "", Protocol::Imaps), "nothing changed yet");
	drop(store);

	let restarted = open(dir.path());
	let waiting = restarted
		.pending_totp("bob")
		.expect("read")
		.expect("waiting");
	assert!(waiting.secret == secret, "another secret waits");
	let confirm = || {
		let issued = issue_recovery_codes().expect("codes");
		restarted
			.confirm_totp_if("bob", &waiting, 1, issued, |_| true)
			.expect("confirm")
	};
	assert!(confirm().is_some());
	assert!(confirm().is_none());
}

#[test]
fn a_confirmation_that_is_not_written_leaves_the_secret_waiting() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin");
	let waiting = store.pending_totp("bob").expect("read").expect("waiting");

	let issued = issue_recovery_codes().expect("codes");
	let refused = store.confirm_totp_if("bob", &waiting, 1, issued, |_| false);

	assert!(refused.is_err());
	assert!(store.pending_totp("bob").expect("read").is_some());
}

#[test]
fn a_waiting_secret_expires() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let seed = secret();
	store
		.begin_totp("bob", &seed, "marker".to_string(), None)
		.expect("begin");
	assert!(store.pending_totp("bob").expect("read").is_some());

	let path = dir.path().join(super::super::FILE_NAME);
	let text = std::fs::read_to_string(&path).expect("read");
	let past: Vec<&str> = text
		.lines()
		.map(|line| {
			if line.starts_with("expires_at") {
				"expires_at = 1"
			} else {
				line
			}
		})
		.collect();
	let expired = past.join("\n");
	std::fs::write(&path, &expired).expect("write");
	assert!(store.pending_totp("bob").expect("read").is_none());
	let kept = std::fs::read_to_string(&path).expect("read");
	assert!(!kept.contains(&seed), "a read leaves the expired seed");

	std::fs::write(&path, &expired).expect("write");
	assert!(
		store
			.factor_ledger()
			.spend_step("JBSWY3DPEHPK3PXP", 1)
			.expect("records")
	);
	let kept = std::fs::read_to_string(&path).expect("read");
	assert!(!kept.contains(&seed), "a write leaves the expired seed");
}

#[test]
fn five_wrong_codes_drop_the_waiting_secret() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin");
	let waiting = store.pending_totp("bob").expect("read").expect("waiting");
	for _ in 0..4 {
		store
			.miss_pending_totp("bob", &waiting.stored)
			.expect("miss");
	}
	assert!(store.pending_totp("bob").expect("read").is_some());
	store
		.miss_pending_totp("bob", &waiting.stored)
		.expect("miss");
	assert!(store.pending_totp("bob").expect("read").is_none());
}

#[test]
fn a_wrong_code_for_a_replaced_secret_leaves_the_new_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let waiting = || store.pending_totp("bob").expect("read").expect("waiting");
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin");
	let first = waiting();
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin again");
	for _ in 0..5 {
		store.miss_pending_totp("bob", &first.stored).expect("miss");
	}
	let second = waiting();
	assert!(second.stored != first.stored);
	for _ in 0..5 {
		store
			.miss_pending_totp("bob", &second.stored)
			.expect("miss");
	}
	assert!(store.pending_totp("bob").expect("read").is_none());
}

#[test]
fn an_enrolment_whose_permission_ended_leaves_the_waiting_secret() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let holder = store.holder_of("bob").expect("bob");
	store.remove("bob").expect("remove");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add another bob");
	let replacement = secret();
	store
		.begin_totp("bob", &replacement, "marker".to_string(), None)
		.expect("begin");
	let refused = store.begin_totp_if("bob", &secret(), |account| holder.is(account));
	assert!(matches!(
		refused,
		Err(crate::directory_store::StoreError::NotFound(_))
	));
	let waiting = store.pending_totp("bob").expect("read").expect("waiting");
	assert!(waiting.secret == replacement, "the new enrolment stays");
}

#[test]
fn the_secret_of_a_removed_account_is_dropped_with_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let old = store.dynamic("bob").and_then(|account| account.id);
	store
		.begin_totp("bob", &secret(), "marker".to_string(), old)
		.expect("begin");
	store.remove("bob").expect("remove");

	store
		.forget_second_factor("bob", old, None)
		.expect("forget");

	assert!(store.pending_totp("bob").expect("read").is_none());
}

#[test]
fn a_secret_of_a_new_account_with_the_name_of_a_removed_one_stays() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let old = store.dynamic("bob").and_then(|account| account.id);
	store
		.begin_totp("bob", &secret(), "marker".to_string(), old)
		.expect("begin the removed bob's");
	store.remove("bob").expect("remove");
	add_bob(&store);
	let new = store.dynamic("bob").and_then(|account| account.id);
	let waiting = secret();
	store
		.begin_totp("bob", &waiting, "marker".to_string(), new)
		.expect("begin the new bob's");

	store
		.forget_second_factor("bob", old, None)
		.expect("forget the removed bob's");

	let kept = store
		.pending_totp("bob")
		.expect("read")
		.expect("the new bob's secret");
	assert!(kept.secret == waiting, "another secret waits");
}

#[test]
fn a_secret_without_an_identifier_stays_while_an_account_holds_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin");

	store
		.forget_second_factor("bob", None, None)
		.expect("forget");

	assert!(store.pending_totp("bob").expect("read").is_some());
}

#[test]
fn a_removal_keeps_the_secret_of_a_new_account_with_the_same_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin");
	store.remove("bob").expect("remove");
	let new = secret();
	let records = super::super::ledger::lock_bounded(&dir.path().join(super::super::FILE_NAME))
		.expect("records");

	let accounts = crate::storage::locked::lock_path(&dir.path().join("accounts.toml"));

	std::thread::scope(|scope| {
		let forget = scope.spawn(|| store.forget_second_factor("bob", None, None));
		std::thread::sleep(std::time::Duration::from_millis(500));
		// Asked from another thread: this one holds the records lock, which
		// comes after the accounts lock in the order.
		let free = scope.spawn(|| {
			let wait = std::time::Duration::from_millis(100);
			crate::storage::lock::FileLock::acquire_within(&accounts, wait).is_ok()
		});
		assert!(
			!free.join().expect("join"),
			"the accounts stay held while the records wait"
		);
		let enrol = scope.spawn(|| {
			add_bob(&store);
			store.begin_totp("bob", &new, "marker".to_string(), None)
		});
		drop(records);
		forget.join().expect("join").expect("forget");
		enrol.join().expect("join").expect("begin");
	});

	let waiting = store.pending_totp("bob").expect("read").expect("waiting");
	assert!(waiting.secret == new, "another secret waits");
}

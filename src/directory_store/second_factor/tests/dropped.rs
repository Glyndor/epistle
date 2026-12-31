//! A later change of the factor drops the secret that waits, and a confirmation
//! of it then finds nothing.

use super::super::store::WaitingFactor;
use super::*;
use crate::directory_store::issue_recovery_codes;

/// Ask for a factor of `bob` that waits, and answer it as a confirmation reads it.
fn ask(store: &AccountStore) -> WaitingFactor {
	store
		.begin_totp("bob", &secret(), "marker".to_string(), None)
		.expect("begin");
	store.pending_totp("bob").expect("read").expect("waiting")
}

fn confirms(store: &AccountStore, waiting: &WaitingFactor) -> bool {
	let issued = issue_recovery_codes().expect("codes");
	store
		.confirm_totp_if("bob", waiting, 1, issued, |_| true)
		.expect("confirm")
		.is_some()
}

fn in_force(store: &AccountStore) -> Option<String> {
	store.dynamic("bob").expect("bob").totp_secret
}

fn enrol(store: &AccountStore) {
	store
		.set_totp_if("bob", Some(secret()), |_| true)
		.expect("enrol");
}

fn enrol_with_code(store: &AccountStore) {
	let issued = issue_recovery_codes().expect("codes");
	store
		.activate_totp_if("bob", secret(), 1, issued, |_| true)
		.expect("activate");
}

fn disable(store: &AccountStore) {
	store.set_totp_if("bob", None, |_| true).expect("disable");
}

fn reset(store: &AccountStore) {
	crate::test_support::accounts::reset(store, "bob");
}

#[test]
fn every_change_of_the_factor_drops_the_waiting_secret() {
	type Change = fn(&AccountStore);
	let changes: [(&str, bool, Change); 6] = [
		("direct enrolment", true, enrol),
		("enrolment confirmed by a code", false, enrol_with_code),
		("disable", true, disable),
		("disable with no factor", false, disable),
		("reset", true, reset),
		("reset with no factor", false, reset),
	];
	for (case, with_factor, change) in changes {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = store_with_bob(dir.path());
		if with_factor {
			enrol(&store);
		}
		let waiting = ask(&store);

		change(&store);

		let changed = in_force(&store);
		assert!(
			store.pending_totp("bob").expect("read").is_none(),
			"{case}: the secret still waits"
		);
		assert!(!confirms(&store, &waiting), "{case}: confirmed");
		assert!(in_force(&store) == changed, "{case}: the factor moved");
	}
}

#[test]
fn a_new_waiting_enrolment_takes_the_place_of_the_first() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let first = ask(&store);
	let second = ask(&store);

	assert!(!confirms(&store, &first));

	assert!(in_force(&store).is_none());
	let kept = store.pending_totp("bob").expect("read").expect("waiting");
	assert!(kept.stored == second.stored, "the second no longer waits");
	assert!(confirms(&store, &second));
}

#[test]
fn a_stored_count_of_wrong_codes_at_or_over_the_limit_drops_the_secret() {
	for count in [5, u32::MAX] {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = store_with_bob(dir.path());
		let waiting = ask(&store);
		let path = dir.path().join(super::super::FILE_NAME);
		let text = std::fs::read_to_string(&path).expect("read");
		assert!(text.contains("misses = 0"), "{count}: no count to rewrite");
		let spent = text.replace("misses = 0", &format!("misses = {count}"));
		std::fs::write(&path, spent).expect("write");

		store
			.miss_pending_totp("bob", &waiting.stored)
			.expect("miss");

		assert!(
			store.pending_totp("bob").expect("read").is_none(),
			"{count}"
		);
		assert!(!confirms(&store, &waiting), "{count}: confirmed");
	}
}

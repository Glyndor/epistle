//! An accepted code is refused afterwards, everywhere and after a restart.

use super::*;

#[test]
fn an_accepted_code_is_refused_on_every_protocol_and_so_is_an_earlier_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	store.set_totp("bob", Some(secret.clone())).expect("enrol");

	let earlier = code(&secret, 0);
	let accepted = code(&secret, 30);
	assert!(signs_in(&store, &accepted, Protocol::Imaps));
	for protocol in [
		Protocol::Imaps,
		Protocol::Submission,
		Protocol::Pop3s,
		Protocol::ManageSieve,
		Protocol::WebDav,
		Protocol::Api,
	] {
		assert!(!signs_in(&store, &accepted, protocol), "{protocol:?}");
		assert!(!signs_in(&store, &earlier, protocol), "{protocol:?}");
	}
}

#[test]
fn a_restart_does_not_open_the_window_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	store.set_totp("bob", Some(secret.clone())).expect("enrol");
	let used = code(&secret, 0);
	assert!(signs_in(&store, &used, Protocol::Imaps));
	drop(store);

	let restarted = open(dir.path());
	assert!(!signs_in(&restarted, &used, Protocol::Imaps));
}

#[test]
fn a_wrong_password_does_not_use_the_code_up() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	store.set_totp("bob", Some(secret.clone())).expect("enrol");
	let good = code(&secret, 0);
	let wrong = format!("{}{good}", fixtures::wrong_password());
	assert_eq!(
		store
			.handle()
			.current()
			.authenticate("bob", &wrong, Protocol::Imaps),
		None
	);
	assert!(signs_in(&store, &good, Protocol::Imaps));
}

#[test]
fn of_many_uses_of_one_step_at_once_one_wins() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ledger = open(dir.path()).factor_ledger();
	let wins: usize = std::thread::scope(|scope| {
		let uses: Vec<_> = (0..8)
			.map(|_| scope.spawn(|| ledger.spend_step("JBSWY3DPEHPK3PXP", 100)))
			.collect();
		uses.into_iter()
			.map(|one| usize::from(one.join().expect("thread").expect("records")))
			.sum()
	});
	assert_eq!(wins, 1);
}

#[test]
fn the_same_secret_again_keeps_the_last_step_that_was_used() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	let activate = |step| {
		store
			.activate_totp_if(
				"bob",
				secret.clone(),
				step,
				crate::directory_store::issue_recovery_codes().expect("codes"),
				|_| true,
			)
			.expect("activate");
	};
	activate(100);
	activate(5);
	assert!(!store.factor_ledger().is_fresh(&secret, 100).expect("read"));
	store
		.set_totp("bob", Some(secret.clone()))
		.expect("the same secret");
	assert!(!store.factor_ledger().is_fresh(&secret, 100).expect("read"));
}

#[test]
fn the_code_after_the_one_used_to_enrol_signs_in_at_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let secret = secret();
	store
		.activate_totp_if(
			"bob",
			secret.clone(),
			crate::limits::epoch_now() / 30,
			crate::directory_store::issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");
	assert!(signs_in(&store, &code(&secret, 30), Protocol::Imaps));
}

#[test]
fn a_restore_keeps_a_change_made_after_the_install() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
	let ledger = store.factor_ledger();
	let secret = secret();
	let set = crate::directory_store::issue_recovery_codes()
		.expect("codes")
		.set;
	let (undo, _) = ledger
		.install_undoable(&secret, set, Some(1))
		.expect("install");
	assert!(ledger.spend_step(&secret, 2).expect("spend"));
	undo.restore().expect("restore");
	assert!(
		!ledger.is_fresh(&secret, 2).expect("read"),
		"the step spent after the install came back"
	);
	assert!(
		ledger.codes(&secret).expect("read").is_some(),
		"the restore removed the recovery set"
	);
}

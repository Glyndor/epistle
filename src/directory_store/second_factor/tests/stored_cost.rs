//! The argon2 cost kept beside a set of recovery codes is bounded before any
//! use of it.

use super::*;
use crate::directory_store::issue_recovery_codes;
use crate::smtp::auth::cost::{MEMORY_CEILING_KIB, PASSES_CEILING};

/// Rewrite the line of `key` in the second-factor file to `value`.
fn set_stored(dir: &Path, key: &str, value: u32) {
	let path = dir.join(super::super::FILE_NAME);
	let kept = std::fs::read_to_string(&path).expect("kept");
	let line = kept
		.lines()
		.find(|line| line.starts_with(key))
		.expect("the line of the key");
	let changed = kept.replace(line, &format!("{key} = {value}"));
	std::fs::write(&path, changed).expect("rewrite");
}

fn a_set_with_it_out_of_bounds_is_refused(key: &str, value: u32) {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_bob(dir.path());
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
	set_stored(dir.path(), key, value);

	assert!(!signs_in(&store, &codes[0], Protocol::Imaps));
	let refused = store.recovery_codes("bob").expect_err("out of bounds");
	assert!(refused.to_string().contains("out of bounds"), "{refused}");
	assert!(signs_in(&store, &code(&secret, 0), Protocol::Imaps));
}

#[test]
fn stored_memory_above_the_ceiling_is_refused_and_totp_still_signs_in() {
	a_set_with_it_out_of_bounds_is_refused("memory_kib", MEMORY_CEILING_KIB + 1);
}

#[test]
fn stored_iterations_above_the_ceiling_are_refused_and_totp_still_signs_in() {
	a_set_with_it_out_of_bounds_is_refused("iterations", PASSES_CEILING + 1);
}

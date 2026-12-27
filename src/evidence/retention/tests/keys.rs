//! Purge statements and acknowledgements across a key rotation.

use super::base::{DAY, short_lived, verified};
use super::*;
use crate::evidence::test_support::at;

#[test]
fn a_purge_is_not_made_with_the_key_a_rotation_has_replaced() {
	let (dir, old, tsa, _chain) = short_lived();
	crate::evidence::rotation::rotate_at(dir.path(), at(DAY + 5, 1)).expect("rotate");
	let new = EvidenceKey::load_or_create(dir.path()).expect("current key");
	assert_ne!(new.id(), old.id());
	// The sweep was given the key it started with: it signs nothing with it
	// now, and refuses the purge for this check.
	let swept = sweep(dir.path(), &old, &[tsa.anchor], at(DAY + 5, 12)).expect("sweep");
	let refused = swept.refused.expect("refused");
	assert!(refused.contains("rotated during the purge"), "{refused}");
	assert_eq!(swept.days, 0);
	let chain = Chain::open(dir.path()).expect("chain");
	assert!(
		chain.days().expect("days").contains(&Day(DAY)),
		"a day went"
	);
	assert_eq!(
		verified(dir.path(), &tsa, at(DAY + 5, 13)).first_break,
		None
	);
}

#[test]
fn a_rotation_while_the_purge_verifies_leaves_the_purge_to_the_next_check() {
	let (dir, old, tsa, _chain) = short_lived();
	let rotated = std::cell::Cell::new(false);
	let swept = sweep_steps(dir.path(), &old, &[tsa.anchor], at(DAY + 5, 12), |step| {
		// The key is rotated after the evidence verified, before the statement.
		if step == Step::Verified && !rotated.replace(true) {
			crate::evidence::rotation::rotate_at(dir.path(), at(DAY + 5, 1)).expect("rotate");
		}
		false
	})
	.expect("sweep");
	let refused = swept.refused.expect("refused");
	assert!(refused.contains("rotated during the purge"), "{refused}");
	assert_eq!(
		verified(dir.path(), &tsa, at(DAY + 5, 13)).first_break,
		None,
		"nothing was signed by the key that was replaced"
	);
	let new = EvidenceKey::load_or_create(dir.path()).expect("the key in force");
	let next = sweep(dir.path(), &new, &[tsa.anchor], at(DAY + 5, 14)).expect("the next check");
	assert_eq!(next.days, 3, "the purge is made by the next check");
	assert_eq!(
		verified(dir.path(), &tsa, at(DAY + 5, 15)).first_break,
		None
	);
}

#[test]
fn a_purge_after_a_rotation_signed_by_the_key_in_force_verifies() {
	let (dir, _old, tsa, _chain) = short_lived();
	crate::evidence::rotation::rotate_at(dir.path(), at(DAY + 5, 1)).expect("rotate");
	let new = EvidenceKey::load_or_create(dir.path()).expect("current key");
	let swept = sweep(dir.path(), &new, &[tsa.anchor], at(DAY + 5, 12)).expect("sweep");
	assert_eq!(swept.days, 3, "the sweep did not take the old days");
	assert_eq!(
		verified(dir.path(), &tsa, at(DAY + 5, 13)).first_break,
		None
	);
}

#[test]
fn acknowledging_a_purge_statement_break_does_not_cover_a_change_in_its_files() {
	use crate::evidence::ack::{Operator, acknowledge_at};
	for file in ["json", "sig"] {
		let (dir, key, tsa, _chain) = short_lived();
		let swept = sweep(dir.path(), &key, &[tsa.anchor], at(DAY + 5, 12)).expect("sweep");
		assert_eq!(swept.days, 3, "the sweep did not take the old days");
		let path = dir
			.path()
			.join(PURGES_DIR)
			.join(format!("{}.json", Day(DAY + 2).name()));
		// The statement edited: the record no longer names it.
		let edited = std::fs::read_to_string(&path)
			.expect("read")
			.replace("\"records\": 3", "\"records\": 2");
		std::fs::write(&path, edited).expect("write");
		let first = verified(dir.path(), &tsa, at(DAY + 5, 13))
			.first_break
			.expect("a break");
		acknowledge_at(
			dir.path(),
			&key,
			&first,
			"edited by hand",
			&Operator::named("uid=0 host=mail"),
			at(DAY + 5, 14),
		)
		.expect("acknowledge");
		assert_eq!(
			verified(dir.path(), &tsa, at(DAY + 5, 15)).first_break,
			None
		);
		// The same break, with another file under it.
		let other = path.with_extension(file);
		let mut bytes = std::fs::read(&other).expect("read");
		bytes.push(b' ');
		std::fs::write(&other, bytes).expect("write");
		let second = verified(dir.path(), &tsa, at(DAY + 5, 16))
			.first_break
			.unwrap_or_else(|| panic!("{file}: the old acknowledgement covers the new state"));
		assert_ne!(second.to_string(), first.to_string(), "{file}");
	}
}

#[test]
fn a_key_file_removed_after_the_check_is_refused_and_not_made_again() {
	let (dir, old, tsa, _chain) = short_lived();
	let removed = std::cell::Cell::new(false);
	let swept = sweep_steps(dir.path(), &old, &[tsa.anchor], at(DAY + 5, 12), |step| {
		// The key file goes after the evidence verified, before the chain lock.
		if step == Step::Verified && !removed.replace(true) {
			std::fs::remove_file(dir.path().join(crate::evidence::key::KEY_FILE)).expect("remove");
		}
		false
	})
	.expect("sweep");
	let refused = swept.refused.expect("refused");
	assert!(refused.contains("rotated during the purge"), "{refused}");
	assert_eq!(swept.days, 0);
	assert!(
		!dir.path().join(crate::evidence::key::KEY_FILE).exists(),
		"the purge created a key file"
	);
}

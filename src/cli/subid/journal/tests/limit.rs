//! Tests for the size limit of a journal that is read back: one at the limit
//! is read whole, one a byte past it is refused.

use super::super::store;

#[test]
fn a_journal_at_the_limit_is_read_and_one_past_it_is_refused() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("epistle-subid");
	let at_limit = "x".repeat(64 * 1024);
	store::write(&dir, Some(at_limit.as_str())).expect("write");
	assert_eq!(
		store::read(&dir).expect("read").as_deref(),
		Some(at_limit.as_str())
	);
	let past = "x".repeat(64 * 1024 + 1);
	store::write(&dir, Some(past.as_str())).expect("write");
	let error = store::read(&dir).expect_err("one byte past the limit is refused");
	assert!(error.contains("too long"), "{error}");
}

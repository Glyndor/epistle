use super::super::{SavedSearch, saved_search_uids};

#[test]
fn saved_search_uids_borrows_the_saved_set() {
	// The `$` set is read where it was saved, so a command that uses it does
	// not copy it. Without a saved set the result is empty.
	let saved = SavedSearch {
		are_uids: true,
		uids: vec![2, 5, 9],
	};
	let uids = saved_search_uids(Some(&saved));
	assert_eq!(uids, &[2, 5, 9][..]);
	assert!(std::ptr::eq(uids.as_ptr(), saved.uids.as_ptr()));
	assert!(saved_search_uids(None).is_empty());
}

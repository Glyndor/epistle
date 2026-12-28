//! A sign-out after a rewrite of the hash moves the digest: the marker the
//! rewrite left no longer names the account's credentials.

use super::identity::rewritten;
use super::*;

#[test]
fn a_sign_out_after_a_rewrite_moves_the_digest() {
	let dir = tempfile::tempdir().expect("dir");
	let store = rewritten(dir.path(), STRONGER);
	let kept = store.credential_fingerprint("alice").expect("digest");
	store.sign_out("alice").expect("sign out");
	assert_ne!(store.credential_fingerprint("alice"), Some(kept));
	assert!(persisted(dir.path()).rehashed.is_none());
}

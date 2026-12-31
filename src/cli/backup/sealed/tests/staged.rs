//! The copy a restore keeps of an encrypted archive is encrypted too.

use std::io::Cursor;

use super::*;
use crate::cli::backup::check_header;
use crate::cli::backup::restore_stage::stage;
use crate::cli::backup::tar_format::tar_gz;

#[test]
fn the_staged_copy_is_sealed_and_a_changed_one_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let plain = tar_gz(&[("data/file".to_string(), 0o600, b"secret".to_vec())]).expect("archive");
	let sealed = seal(&plain, &recipient);
	let identity = Identity::load(&identity).expect("identity");

	// What the restore is handed is the archive as it came.
	let mut input = check_header(Cursor::new(sealed.clone()), Some(&identity)).expect("header");
	let staged = stage(&mut input, &dir.path().join("data")).expect("stage");
	assert_eq!(std::fs::read(&staged.path).expect("read"), sealed);

	let read_back = || {
		let mut reader = staged.reader(Some(&identity), u64::MAX)?;
		while reader.next_member()?.is_some() {}
		reader.drain()
	};
	read_back().expect("the copy as it was staged");
	let mut changed = sealed.clone();
	*changed.last_mut().expect("bytes") ^= 1;
	std::fs::write(&staged.path, changed).expect("change");
	assert!(read_back().is_err(), "a changed copy was accepted");
}

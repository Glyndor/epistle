//! The walk of the message directories: only a name that is a message id and
//! ends in `.eml` is a message.

use super::*;
use crate::imap::threads::disk;
use crate::util::path_component::AccountName;

#[test]
fn only_a_message_id_with_the_eml_extension_is_a_message() {
	let (dir, crypto) = plain();
	let valid = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let other = Uuid::now_v7();
	let new = file(dir.path(), "new");
	for name in [
		"notes.eml".to_string(),
		format!("{other}.eml.tmp"),
		format!("{other}.EML"),
	] {
		std::fs::write(new.join(name), b"x").expect("write");
	}
	let root = AccountName::new("alice")
		.expect("name")
		.root(dir.path())
		.expect("root");
	let stored = disk::walk(&root);
	assert!(stored.failed.is_none());
	assert_eq!(stored.messages.keys().copied().collect::<Vec<_>>(), [valid]);
}

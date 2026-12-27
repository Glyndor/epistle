//! The mailbox index of an encrypted store keeps the plaintext size of each
//! message, also after a UIDPLUS lookup has opened the mailbox.

use super::*;
use crate::storage::MessageCrypto;

#[test]
fn appenduid_keeps_the_plaintext_size_of_an_encrypted_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::for_test(&crate::test_support::fixtures::bytes::<32>());
	let body = b"Subject: sized\r\n\r\n0123456789abcdef\r\n";
	let id = append(dir.path(), "alice", "INBOX", &[], body, &crypto).expect("append");
	assert!(appenduid(dir.path(), "alice", "INBOX", id, &crypto).is_some());
	let snapshot = Snapshot::open(dir.path(), "alice", "INBOX", &crypto).expect("snapshot");
	let sizes: Vec<u64> = snapshot.messages().map(|message| message.size).collect();
	assert_eq!(sizes, vec![body.len() as u64]);
}

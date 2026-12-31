use super::*;

use crate::imap::mailbox;
use crate::search::{indexer, set_enabled};
use crate::storage::MessageCrypto;
use crate::test_support::fixtures;

const WORD: &str = "zanzibarquokka";

/// A session of `alice` whose at-rest crypto is `crypto`, the same key the
/// index pass is given, so the index written by the pass is the one read.
fn logged_in_with(dir: &std::path::Path, crypto: &MessageCrypto) -> Session {
	let mut session = Session::new("mail.example.org", dir.to_path_buf(), directory())
		.with_crypto(crypto.clone());
	let output = session.command_line(&format!("a1 LOGIN alice {}", fixtures::password()));
	assert!(text(&output).contains("a1 OK"), "{}", text(&output));
	session
}

/// `SEARCH BODY`, `SEARCH TEXT` and `UID SEARCH TEXT` for the word, as the
/// three answers the client sees.
fn answers(session: &mut Session) -> [String; 3] {
	[
		format!("s SEARCH BODY {WORD}"),
		format!("t SEARCH TEXT {WORD}"),
		format!("u UID SEARCH TEXT {WORD}"),
	]
	.map(|command| text(&session.command_line(&command)))
}

#[test]
fn search_text_and_body_agree_before_and_after_the_index_pass() {
	set_enabled(true);
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::for_test(&fixtures::bytes::<32>());
	mailbox::ensure_defaults(dir.path(), "alice").expect("defaults");
	// The index key is bound to the account identifier in its marker file,
	// which the directory store writes when it issues the identifier.
	std::fs::write(
		dir.path().join("accounts").join("alice").join("account.id"),
		format!("{}\n", crate::directory_store::AccountId::new()),
	)
	.expect("marker");
	deliver(
		dir.path(),
		format!("Subject: one\r\n\r\n{WORD} in the body\r\n").as_bytes(),
	);
	deliver(dir.path(), b"Subject: two\r\n\r\nnothing relevant\r\n");
	let mut session = logged_in_with(dir.path(), &crypto);
	assert!(text(&session.command_line("s SELECT INBOX")).contains("s OK"));

	let expected = [
		"* SEARCH 1\r\ns OK SEARCH completed\r\n".to_string(),
		"* SEARCH 1\r\nt OK SEARCH completed\r\n".to_string(),
		"* SEARCH 1\r\nu OK SEARCH completed\r\n".to_string(),
	];
	// Before the pass the index is not built, so the answers come from a scan.
	assert_eq!(answers(&mut session), expected);

	indexer::drain_account(dir.path(), "alice", &crypto, false).expect("drain");
	// After the pass the same answers come from the index.
	assert_eq!(answers(&mut session), expected);
}

#[test]
fn keys_the_index_cannot_narrow_answer_as_the_scan_does() {
	set_enabled(true);
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::for_test(&fixtures::bytes::<32>());
	mailbox::ensure_defaults(dir.path(), "alice").expect("defaults");
	std::fs::write(
		dir.path().join("accounts").join("alice").join("account.id"),
		format!("{}\n", crate::directory_store::AccountId::new()),
	)
	.expect("marker");
	for subject in ["alpha", "beta", "gamma"] {
		deliver(
			dir.path(),
			format!("Subject: {subject}\r\n\r\ntext\r\n").as_bytes(),
		);
	}
	let mut session = logged_in_with(dir.path(), &crypto);
	assert!(text(&session.command_line("s SELECT INBOX")).contains("s OK"));
	let expected = [
		(
			"a SEARCH ALL",
			"* SEARCH 1 2 3\r\na OK SEARCH completed\r\n",
		),
		(
			"b SEARCH SUBJECT alpha",
			"* SEARCH 1\r\nb OK SEARCH completed\r\n",
		),
		(
			"c SEARCH FROM nobody@x.test",
			"* SEARCH\r\nc OK SEARCH completed\r\n",
		),
	];
	for pass in [false, true] {
		if pass {
			indexer::drain_account(dir.path(), "alice", &crypto, false).expect("drain");
		}
		for (command, reply) in expected {
			assert_eq!(
				text(&session.command_line(command)),
				reply,
				"indexed: {pass}"
			);
		}
	}
}

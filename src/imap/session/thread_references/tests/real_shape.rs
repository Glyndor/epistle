//! THREAD=REFERENCES on a reply that carries seven `References`, as mail
//! clients write them, with the other six ancestors missing from the mailbox.

use super::*;

const REPLY: &str = include_str!("../../../../../tests/fixtures/mime/reply_thread.eml");

fn threads(mails: &[(u32, &str)]) -> String {
	let mut threader = Threader::new();
	for &(seqno, text) in mails {
		threader.add(seqno, seqno * 10, 0, text);
	}
	let mut out = String::new();
	threader.render(false, &mut out);
	out
}

#[test]
fn a_reply_with_seven_references_threads_under_the_first_message() {
	let first = "Message-ID: <hilo-1@example.org>\r\nSubject: Presupuesto\r\n\r\nbody\r\n";
	// Six ancestors are not in the mailbox: their dummies are pruned.
	assert_eq!(threads(&[(1, first), (2, REPLY)]), "(1 2)");
}

#[test]
fn a_reply_whose_ancestors_are_all_missing_stands_alone() {
	assert_eq!(threads(&[(2, REPLY)]), "(2)");
}

//! Giving the queue entries that predate the identifier the one their account
//! holds now.

use super::*;
use crate::directory_store::AccountId;

fn message() -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "alice@example.org".into(),
		recipients: vec!["bob@example.org".into()],
		data: b"Subject: hi\r\n\r\nhello\r\n".to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

fn queue(spool: &FsSpool, account: Option<&str>, held: Option<AccountId>) -> Uuid {
	let extra = BTreeMap::new();
	let options = StoreOptions {
		account,
		extra: &extra,
		owner: None,
		class: crate::evidence::MailClass::Personal,
		evidence: None,
		retain_days: 0,
	};
	spool
		.store_stamped(&message(), Uuid::now_v7(), &options, held)
		.expect("store")
}

#[test]
fn an_entry_without_an_identifier_gets_the_one_its_account_holds() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let (held, other) = (AccountId::new(), AccountId::new());
	let old = queue(&spool, Some("spool-fill-alice"), None);
	let stamped = queue(&spool, Some("spool-fill-alice"), Some(other));
	let nameless = queue(&spool, Some("spool-fill-nobody"), None);
	let relayed = queue(&spool, None, None);

	let id_of = |name: &str| (name == "spool-fill-alice").then_some(held);
	assert_eq!(spool.fill_account_ids(id_of).expect("fill"), 1);
	let identifier = |id: Uuid| spool.load(id).expect("load").envelope.account_id;
	assert_eq!(identifier(old), Some(held));
	assert_eq!(identifier(stamped), Some(other), "never rewritten");
	assert_eq!(identifier(nameless), None, "its account has none");
	assert_eq!(identifier(relayed), None, "no account");
	assert_eq!(spool.fill_account_ids(id_of).expect("again"), 0);
}

#[test]
fn the_rest_of_the_envelope_and_the_message_are_untouched() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let id = queue(&spool, Some("spool-fill-same"), None);
	let before = spool.load(id).expect("load");
	let held = AccountId::new();
	spool.fill_account_ids(|_| Some(held)).expect("fill");
	let after = spool.load(id).expect("load");
	assert_eq!(after.data, before.data);
	let mut expected = before.envelope;
	expected.account_id = Some(held);
	assert_eq!(after.envelope, expected);
}

//! The account identifier kept in the envelope next to the account name.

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

fn options<'a>(account: Option<&'a str>, extra: &'a BTreeMap<String, String>) -> StoreOptions<'a> {
	StoreOptions {
		account,
		extra,
		owner: None,
		class: crate::evidence::MailClass::Personal,
		evidence: None,
		retain_days: 0,
	}
}

#[test]
fn the_identifier_is_written_next_to_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let held = AccountId::new();
	let extra = BTreeMap::new();
	let id = spool
		.store_stamped(
			&message(),
			Uuid::now_v7(),
			&options(Some("spool-id-alice"), &extra),
			Some(held),
		)
		.expect("store");
	let envelope = spool.load(id).expect("load").envelope;
	assert_eq!(envelope.account.as_deref(), Some("spool-id-alice"));
	assert_eq!(envelope.account_id, Some(held));
}

#[test]
fn the_identifier_the_process_knows_for_the_name_is_the_one_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let held = AccountId::new();
	crate::log_id::set_for_tests("spool-id-known", held);
	let extra = BTreeMap::new();
	let id = spool
		.store_with(
			&message(),
			Uuid::now_v7(),
			&options(Some("spool-id-known"), &extra),
		)
		.expect("store");
	assert_eq!(
		spool.load(id).expect("load").envelope.account_id,
		Some(held)
	);
}

#[test]
fn an_entry_without_an_account_keeps_no_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let extra = BTreeMap::new();
	let id = spool
		.store_stamped(
			&message(),
			Uuid::now_v7(),
			&options(None, &extra),
			Some(AccountId::new()),
		)
		.expect("store");
	let envelope = spool.load(id).expect("load").envelope;
	assert_eq!(envelope.account, None);
	assert_eq!(envelope.account_id, None);
}

#[test]
fn an_account_without_an_identifier_writes_no_field() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let extra = BTreeMap::new();
	let id = spool
		.store_stamped(
			&message(),
			Uuid::now_v7(),
			&options(Some("spool-id-bare"), &extra),
			None,
		)
		.expect("store");
	let envelope = spool.load(id).expect("load").envelope;
	let json = serde_json::to_value(&envelope).expect("json");
	assert!(
		json.get("account_id").is_none(),
		"an envelope without an identifier is byte-compatible with the old shape"
	);
}

#[test]
fn an_envelope_without_the_field_or_with_a_bad_one_still_loads() {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = FsSpool::open(dir.path()).expect("open spool");
	let extra = BTreeMap::new();
	let id = spool
		.store_stamped(
			&message(),
			Uuid::now_v7(),
			&options(Some("spool-id-old"), &extra),
			Some(AccountId::new()),
		)
		.expect("store");
	let envelope = spool.load(id).expect("load").envelope;
	let mut json = serde_json::to_value(&envelope).expect("json");
	let fields = json.as_object_mut().expect("object");
	fields.remove("account_id");
	let old: Envelope = serde_json::from_value(json.clone()).expect("an old envelope loads");
	assert_eq!(old.account_id, None);
	assert_eq!(old.account.as_deref(), Some("spool-id-old"));
	for junk in [
		serde_json::json!("not-an-id"),
		serde_json::json!(7),
		serde_json::json!(["x"]),
	] {
		json["account_id"] = junk;
		let read: Envelope = serde_json::from_value(json.clone()).expect("a bad field is ignored");
		assert_eq!(read.account_id, None);
	}
}

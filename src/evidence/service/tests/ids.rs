//! The identifier of the account that an evidence record carries.

use super::base::{METADATA, records, service, submitted};
use super::*;

#[test]
fn an_acceptance_carries_the_account_identifier_beside_the_name_when_there_is_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let service = service(dir.path());
	let recipients = vec!["student@example.net".to_string()];
	let id = crate::directory_store::AccountId::new();
	let with_id = Submitted {
		account_id: Some(id),
		..submitted(b"Subject: a\r\n\r\nbody\r\n", &recipients)
	};
	service.accept(&with_id, METADATA).expect("with id");
	let without = Submitted {
		spool_id: Uuid::from_u128(8),
		..submitted(b"Subject: b\r\n\r\nbody\r\n", &recipients)
	};
	service.accept(&without, METADATA).expect("without id");
	let records = records(dir.path());
	let accepted: Vec<_> = records
		.iter()
		.filter_map(|record| match &record.entry {
			Entry::Accepted(accepted) => Some(accepted),
			_ => None,
		})
		.collect();
	assert_eq!(accepted[0].account, "notices");
	assert_eq!(accepted[0].account_id, Some(id));
	assert_eq!(accepted[1].account_id, None);
	// A record with no identifier is the line an older release wrote: the
	// field is absent, not null.
	let line = serde_json::to_string(accepted[1]).expect("line");
	assert!(!line.contains("account_id"), "{line}");
	let back: Accepted = serde_json::from_str(&line).expect("read");
	assert_eq!(back.account_id, None);
}

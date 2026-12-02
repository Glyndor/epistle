//! Inbound mail with the header block Exchange writes, over SMTP: the stored
//! copy keeps the foreign fields as they came, and the one claim of the
//! server's own authentication id that the sender wrote is removed.

use crate::smtp::trace::header_values;

const EXCHANGE: &str = include_str!("../../../../../../tests/fixtures/mime/exchange_headers.eml");

/// The copy `alice` stores of `EXCHANGE` sent after `extra` fields.
async fn stored_with(extra: &str) -> String {
	let copies = super::tests_trace::deliver_inbound(&format!("{extra}{EXCHANGE}")).await;
	assert_eq!(copies.len(), 1);
	copies.into_iter().next().expect("one copy")
}

#[tokio::test]
async fn a_message_with_sixty_two_fields_is_accepted_and_stored_whole() {
	// The limit is `MAX_HEADER_FIELDS` (9 900), far above this block.
	let copy = stored_with("").await;
	let stored = copy.as_bytes();
	assert!(crate::util::header_block::field_count(stored) > 60);
	assert_eq!(header_values(stored, "Return-Path"), ["<x@example.net>"]);
	assert_eq!(header_values(stored, "Delivered-To"), ["alice@example.org"]);
	assert_eq!(header_values(stored, "X-MS-TNEF-Correlator"), [""]);
	assert_eq!(header_values(stored, "msip_labels"), [""]);
	assert_eq!(header_values(stored, "DKIM-Signature").len(), 1);
	for name in [
		"ARC-Seal",
		"ARC-Message-Signature",
		"ARC-Authentication-Results",
	] {
		assert_eq!(header_values(stored, name).len(), 2, "{name}");
	}
	let long = header_values(stored, "x-ms-exchange-antispam-messagedata-0");
	assert_eq!(long.len(), 1);
	let flat = long[0].replace(' ', "");
	assert!(
		(800..=1000).contains(&flat.len()),
		"{} characters",
		flat.len()
	);
}

#[tokio::test]
async fn a_foreign_lowercase_authentication_results_stays_foreign() {
	let copy = stored_with("").await;
	let results = header_values(copy.as_bytes(), "Authentication-Results");
	assert_eq!(results.len(), 1, "{results:?}");
	assert!(
		results[0].starts_with("mx.example.net; dkim=none"),
		"{results:?}"
	);
}

#[tokio::test]
async fn a_claim_under_the_servers_own_id_is_removed_and_the_foreign_one_kept() {
	let forged = "authentication-results: MAIL.EXAMPLE.ORG; dkim=pass; spf=pass\r\n";
	let copy = stored_with(forged).await;
	let results = header_values(copy.as_bytes(), "Authentication-Results");
	assert_eq!(results.len(), 1, "{results:?}");
	assert!(results[0].starts_with("mx.example.net;"), "{results:?}");
	assert!(!copy.contains("dkim=pass"), "{copy}");
}

//! Final delivery of mail with the header block Exchange writes: the copy is
//! the original, byte for byte, behind the two local fields.

use super::base::{directory, message};
use super::trace::{fields, stored};
use super::*;

const EXCHANGE: &[u8] = include_bytes!("../../../../tests/fixtures/mime/exchange_headers.eml");

#[test]
fn an_exchange_block_is_stored_whole_behind_the_local_fields() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let mut inbound = message(&["alice@example.org"]);
	inbound.data = EXCHANGE.to_vec();
	delivery
		.deliver(inbound)
		.expect("a block of 62 fields is accepted");

	let copies = stored(dir.path(), "alice");
	assert_eq!(copies.len(), 1);
	let local = "Return-Path: <sender@elsewhere.example>\r\nDelivered-To: alice@example.org\r\n";
	let original = std::str::from_utf8(EXCHANGE).expect("ascii");
	let carried = original
		.strip_prefix("Return-Path: <remitente@example.net>\r\n")
		.expect("the fixture starts with its own Return-Path");
	assert_eq!(copies[0], format!("{local}{carried}"));
	assert_eq!(fields(&copies[0], "return-path"), 1);
	assert_eq!(fields(&copies[0], "authentication-results"), 1);
	assert_eq!(fields(&copies[0], "msip_labels"), 1);
}

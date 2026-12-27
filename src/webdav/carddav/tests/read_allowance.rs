//! The bytes an `addressbook-query` reads have an allowance of their own: an
//! address book that fits it is listed whole, and a card that does not fit
//! ends the listing with the truncation of RFC 6352 §8.6.

use super::super::report_within;

const QUERY: &[u8] = b"<C:addressbook-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><D:prop><D:getetag/></D:prop><C:filter><C:prop-filter name=\"FN\"/></C:filter></C:addressbook-query>";

/// A vCard of about `size` bytes with a formatted name.
fn card(size: usize) -> String {
	let pad = "x".repeat(size.saturating_sub(120));
	format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c\r\nFN:Ada {pad}\r\nEND:VCARD\r\n")
}

/// A root holding the address book `book` with `cards` cards of `size` bytes.
fn collection(cards: usize, size: usize) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let book = dir.path().join("book");
	std::fs::create_dir(&book).expect("address book");
	for n in 0..cards {
		std::fs::write(book.join(format!("c{n}.vcf")), card(size)).expect("card");
	}
	dir
}

/// The body of the answer to the query, with `allowance` bytes for the reads.
async fn answer(dir: &std::path::Path, allowance: usize) -> String {
	let target = dir.join("book");
	let response = report_within(dir, &target, QUERY, allowance).await;
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	String::from_utf8(bytes.to_vec()).expect("utf8")
}

#[tokio::test]
async fn an_address_book_within_the_read_allowance_is_listed_whole() {
	let dir = collection(10, 2048);
	let text = answer(dir.path(), 64 * 1024).await;
	assert_eq!(text.matches(".vcf</D:href>").count(), 10, "{text}");
	assert!(!text.contains("number-of-matches-within-limits"), "{text}");
}

#[tokio::test]
async fn a_card_past_the_read_allowance_ends_the_listing_and_says_so() {
	let dir = collection(100, 2048);
	let text = answer(dir.path(), 64 * 1024).await;
	let listed = text.matches(".vcf</D:href>").count();
	assert!(listed > 0 && listed < 100, "listed {listed}");
	assert!(text.contains("number-of-matches-within-limits"), "{text}");
}

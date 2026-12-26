//! The bytes a `calendar-query` reads have an allowance of their own: a
//! collection that fits it is listed whole, and an object that does not fit
//! ends the listing with the truncation of RFC 4791 §9.6.

use super::super::report_within;

const QUERY: &[u8] = b"<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"/></C:comp-filter></C:filter></C:calendar-query>";

/// A calendar object of about `size` bytes: one event with a long summary.
fn object(size: usize) -> String {
	let pad = "x".repeat(size.saturating_sub(120));
	format!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTART:20260115T090000Z\r\nDTEND:20260115T100000Z\r\nSUMMARY:{pad}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	)
}

/// A root holding the calendar `cal` with `objects` objects of `size` bytes.
fn collection(objects: usize, size: usize) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let cal = dir.path().join("cal");
	std::fs::create_dir(&cal).expect("calendar");
	for n in 0..objects {
		std::fs::write(cal.join(format!("e{n}.ics")), object(size)).expect("object");
	}
	dir
}

/// The body of the answer to the query, with `allowance` bytes for the reads.
async fn answer(dir: &std::path::Path, allowance: usize) -> String {
	let target = dir.join("cal");
	let response = report_within(dir, &target, QUERY, allowance).await;
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	String::from_utf8(bytes.to_vec()).expect("utf8")
}

#[tokio::test]
async fn a_collection_within_the_read_allowance_is_listed_whole() {
	let dir = collection(10, 2048);
	let text = answer(dir.path(), 64 * 1024).await;
	assert_eq!(text.matches(".ics</D:href>").count(), 10, "{text}");
	assert!(!text.contains("number-of-matches-within-limits"), "{text}");
}

/// Each object's bytes are charged once: about 20 KB of objects fit a 24 KB
/// allowance whole, although they are more than half of it.
#[tokio::test]
async fn a_collection_that_fits_the_allowance_but_not_its_half_is_listed_whole() {
	let dir = collection(10, 2048);
	let text = answer(dir.path(), 24_000).await;
	assert_eq!(text.matches(".ics</D:href>").count(), 10, "{text}");
	assert!(!text.contains("number-of-matches-within-limits"), "{text}");
}

#[tokio::test]
async fn an_object_past_the_read_allowance_ends_the_listing_and_says_so() {
	let dir = collection(100, 2048);
	let text = answer(dir.path(), 64 * 1024).await;
	let listed = text.matches(".ics</D:href>").count();
	assert!(listed > 0 && listed < 100, "listed {listed}");
	assert!(text.contains("number-of-matches-within-limits"), "{text}");
}

/// An object the filter leaves out was read all the same: it spends the
/// allowance, and the answer says the listing is short.
#[tokio::test]
async fn objects_that_do_not_match_still_spend_the_read_allowance() {
	let dir = collection(100, 2048);
	let none = String::from_utf8(QUERY.to_vec())
		.expect("utf8")
		.replace("name=\"VEVENT\"", "name=\"VTODO\"");
	let target = dir.path().join("cal");
	let response = report_within(dir.path(), &target, none.as_bytes(), 24 * 1024).await;
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	let text = String::from_utf8(bytes.to_vec()).expect("utf8");

	assert_eq!(text.matches(".ics</D:href>").count(), 0, "{text}");
	assert!(text.contains("number-of-matches-within-limits"), "{text}");
}

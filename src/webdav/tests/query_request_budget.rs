//! The work one `calendar-query` request may cost in all, over every object
//! of the collection it searches.
//!
//! The bound on one object (see `request_budget`) does not bound a request:
//! a collection of many objects, each just under it, would multiply it. The
//! objects share a further budget, and a request that spends it ends with the
//! `number-of-matches-within-limits` truncation.

use super::hostile_content::calendar;
use crate::webdav::caldav_filter::{self, MAX_QUERY_WORK, MAX_REQUEST_WORK};
use crate::webdav::caldav_filter_ical;
use crate::webdav::test_support::{MKCOL_ADDRESSBOOK, MKCOL_CALENDAR, send_as_alice, test_app};
use axum::http::StatusCode;

/// One series that walks twelve thousand daily periods before the window. A
/// daily period with seven `BYDAY` entries costs eight steps, so the series
/// costs about 96,000 of the 100,000 of one object.
fn series() -> String {
	"BEGIN:VEVENT\r\nDTSTART:20260101T000000Z\r\nRRULE:FREQ=DAILY;COUNT=12000;BYDAY=MO,TU,WE,TH,FR,SA,SU\r\nSUMMARY:decoy\r\nEND:VEVENT\r\n".to_string()
}

const QUERY: &str = "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"90000101T000000Z\" end=\"90010101T000000Z\"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";

/// What a search spends comes out of the budget it was given.
#[test]
fn a_search_spends_the_budget_it_is_given() {
	let filter = caldav_filter::parse(QUERY).expect("supported filter");
	let ics = calendar(&series());
	let mut left = MAX_QUERY_WORK;
	assert_eq!(
		caldav_filter::matches_within(&filter, &ics, &mut left),
		Ok(false)
	);
	assert!(left < MAX_QUERY_WORK - 50_000, "spent too little: {left}");
	// What is left is not enough for a second one.
	assert!(caldav_filter::matches_within(&filter, &ics, &mut left).is_err());
}

/// Objects that each fit their own bound, in a collection too big for the
/// request as a whole: the reply stops with the truncation on the collection
/// instead of searching every one of them.
#[tokio::test]
async fn a_query_over_many_costly_objects_stops_at_the_request_budget() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/cal", &[], MKCOL_CALENDAR).await;
	assert_eq!(status, StatusCode::CREATED);
	// Each object costs more than its own bound, so each one spends the
	// whole of what it is granted.
	let objects = 2 * MAX_REQUEST_WORK / MAX_QUERY_WORK;
	let body = calendar(&series().repeat(2));
	for index in 0..objects {
		let (status, _) = send_as_alice(
			&app,
			"PUT",
			&format!("/cal/{index}.ics"),
			&[],
			body.as_bytes(),
		)
		.await;
		assert_eq!(status, StatusCode::CREATED);
	}
	let (status, text) =
		send_as_alice(&app, "REPORT", "/cal", &[("Depth", "1")], QUERY.as_bytes()).await;
	assert_eq!(status, StatusCode::MULTI_STATUS);
	assert!(
		text.contains("<D:number-of-matches-within-limits/>"),
		"the request was not cut short: {text}"
	);
	let answered = text.matches("507 Insufficient Storage").count();
	assert!(
		answered <= MAX_REQUEST_WORK / MAX_QUERY_WORK + 2,
		"{answered} of {objects} objects were searched"
	);
}

/// The work one object of the series costs: the twelve thousand periods its
/// series walks, eight steps each, and the component that holds them.
fn series_work() -> usize {
	let filter = caldav_filter::parse(QUERY).expect("supported filter");
	let mut left = MAX_QUERY_WORK;
	caldav_filter::matches_within(&filter, &calendar(&series()), &mut left)
		.expect("one series fits its own bound");
	MAX_QUERY_WORK - left
}

/// An object of `lines` property lines in one `VEVENT`: a `DTSTART` and
/// `A:B` lines.
fn object(lines: usize) -> String {
	format!(
		"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20260101T000000Z\r\n{}END:VEVENT\r\nEND:VCALENDAR\r\n",
		"A:B\r\n".repeat(lines)
	)
}

/// An event inside the window the query asks for.
fn event_in_window() -> &'static str {
	"BEGIN:VEVENT\r\nDTSTART:90000101T000000Z\r\nSUMMARY:needle\r\nEND:VEVENT\r\n"
}

/// An object over its own bound is answered with its own `507`, and the
/// objects around it are answered as usual: the request is not cut short.
/// The objects that cost the request its work leave it with less than one
/// object bound, so the object over its bound is read with what is left of
/// the request: it broke the bound of one object, not the bound of the
/// request, and the two are told apart.
#[tokio::test]
async fn an_object_over_its_bound_gets_its_own_507_with_the_request_almost_spent() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/cal", &[], MKCOL_CALENDAR).await;
	assert_eq!(status, StatusCode::CREATED);
	// Every object of the series fits its own bound and costs the request
	// its work: together they leave it with less than one object bound.
	let objects = MAX_REQUEST_WORK / series_work();
	let body = calendar(&series());
	for index in 0..objects {
		let (status, _) = send_as_alice(
			&app,
			"PUT",
			&format!("/cal/costly{index}.ics"),
			&[],
			body.as_bytes(),
		)
		.await;
		assert_eq!(status, StatusCode::CREATED);
	}
	// A DTSTART and 100,000 A:B lines: 100,001 property lines, one past the
	// bound.
	let (status, _) = send_as_alice(
		&app,
		"PUT",
		"/cal/over.ics",
		&[],
		object(caldav_filter_ical::MAX_OBJECT_PROPERTIES).as_bytes(),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
	// An event inside the window the query asks for.
	let (status, _) = send_as_alice(
		&app,
		"PUT",
		"/cal/small.ics",
		&[],
		calendar(event_in_window()).as_bytes(),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, text) =
		send_as_alice(&app, "REPORT", "/cal", &[("Depth", "1")], QUERY.as_bytes()).await;
	assert_eq!(status, StatusCode::MULTI_STATUS);
	assert!(
		!text.contains("number-of-matches-within-limits"),
		"the request was cut short: {text}"
	);
	let over = response_for(&text, "/cal/over.ics");
	assert!(over.contains("507 Insufficient Storage"), "{over}");
	let small = response_for(&text, "/cal/small.ics");
	assert!(small.contains("HTTP/1.1 200 OK"), "{small}");
}

/// Lines of `X-P:v` in a card that costs `CARD_WORK` units: with `FN` the card
/// holds 10,000 properties, and each of the four negated prop-filters reads all
/// of them and compares the 9,999 values.
pub(super) const CARD_LINES: usize = 9_999;

/// The units one such card costs: four negated prop-filters, each reading the
/// card's properties and comparing its values once, which is 19,999 each.
pub(super) const CARD_WORK: usize = 4 * (2 * CARD_LINES + 1);

/// A card of `lines` `X-P:v` lines and `FN:Ana`.
pub(super) fn card(lines: usize) -> String {
	format!(
		"BEGIN:VCARD\r\nFN:Ana\r\n{}END:VCARD\r\n",
		"X-P:v\r\n".repeat(lines)
	)
}

/// An `addressbook-query` whose `allof` filter holds four negated prop-filters
/// on `X-P`. No card is refused by them, so each card costs `CARD_WORK`.
pub(super) fn costly_card_query() -> String {
	let prop_filter = "<CR:prop-filter name=\"X-P\"><CR:text-match negate-condition=\"yes\">z</CR:text-match></CR:prop-filter>";
	format!(
		"<CR:addressbook-query xmlns:CR=\"urn:ietf:params:xml:ns:carddav\" xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop><CR:filter test=\"allof\">{}</CR:filter></CR:addressbook-query>",
		prop_filter.repeat(4)
	)
}

/// The reply that names `href`, or the whole reply when it names none. The
/// folder is read in an order the server does not control, so the answers are
/// read one by one and not in the order they came.
pub(super) fn response_for(text: &str, href: &str) -> String {
	text.split("<D:response>")
		.find(|part| part.contains(href))
		.unwrap_or_else(|| panic!("no response for {href}: {text}"))
		.to_string()
}

/// Cards that each fit their own bound, in an address book too big for the
/// request as a whole: the reply stops with the truncation on the collection,
/// as the calendar query does.
#[tokio::test]
async fn an_address_book_query_over_costly_cards_stops_at_the_request_budget() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/book", &[], MKCOL_ADDRESSBOOK).await;
	assert_eq!(status, StatusCode::CREATED);
	// Fifty cards of CARD_WORK each are more than twice the request budget.
	let objects = 50;
	let body = card(CARD_LINES);
	for index in 0..objects {
		let (status, _) = send_as_alice(
			&app,
			"PUT",
			&format!("/book/{index}.vcf"),
			&[],
			body.as_bytes(),
		)
		.await;
		assert_eq!(status, StatusCode::CREATED);
	}
	let (status, text) = send_as_alice(
		&app,
		"REPORT",
		"/book",
		&[("Depth", "1")],
		costly_card_query().as_bytes(),
	)
	.await;
	assert_eq!(status, StatusCode::MULTI_STATUS);
	assert!(
		text.contains("<D:number-of-matches-within-limits/>"),
		"the request was not cut short: {text}"
	);
	let answered = text.matches("HTTP/1.1 200 OK").count();
	assert!(
		answered <= MAX_REQUEST_WORK / CARD_WORK + 2,
		"{answered} of {objects} cards were searched"
	);
}

/// One card over its own bound is answered with its own `507`, and the cards
/// around it are answered as usual: the request is not cut short.
#[tokio::test]
async fn one_card_over_its_bound_gets_its_own_507_and_the_others_are_answered() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/book", &[], MKCOL_ADDRESSBOOK).await;
	assert_eq!(status, StatusCode::CREATED);
	for name in ["ok0", "ok1", "ok2"] {
		let (status, _) = send_as_alice(
			&app,
			"PUT",
			&format!("/book/{name}.vcf"),
			&[],
			card(2).as_bytes(),
		)
		.await;
		assert_eq!(status, StatusCode::CREATED);
	}
	// FN plus 20,000 X-P lines: 20,001 properties, one past the bound.
	let (status, _) =
		send_as_alice(&app, "PUT", "/book/over.vcf", &[], card(20_000).as_bytes()).await;
	assert_eq!(status, StatusCode::CREATED);
	let query = "<CR:addressbook-query xmlns:CR=\"urn:ietf:params:xml:ns:carddav\" xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop><CR:filter><CR:prop-filter name=\"FN\"><CR:text-match match-type=\"equals\">Ana</CR:text-match></CR:prop-filter></CR:filter></CR:addressbook-query>";
	let (status, text) =
		send_as_alice(&app, "REPORT", "/book", &[("Depth", "1")], query.as_bytes()).await;
	assert_eq!(status, StatusCode::MULTI_STATUS);
	assert!(
		!text.contains("number-of-matches-within-limits"),
		"the request was cut short: {text}"
	);
	let over = response_for(&text, "/book/over.vcf");
	assert!(over.contains("507 Insufficient Storage"), "{over}");
	for name in ["ok0", "ok1", "ok2"] {
		let ok = response_for(&text, &format!("/book/{name}.vcf"));
		assert!(ok.contains("HTTP/1.1 200 OK"), "{ok}");
	}
}

/// A card over its own bound is answered with its own `507`, and the cards
/// around it are answered as usual: the request is not cut short. The cards
/// that cost the request its work leave it with less than one object bound,
/// so the card over its bound is read with what is left of the request: it
/// broke the bound of one card, not the bound of the request, and the two are
/// told apart.
#[tokio::test]
async fn a_card_over_its_bound_gets_its_own_507_with_the_request_almost_spent() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/book", &[], MKCOL_ADDRESSBOOK).await;
	assert_eq!(status, StatusCode::CREATED);
	// Every card of CARD_LINES fits its own bound and costs the request its
	// work: together they leave it with less than one object bound.
	let cards = MAX_REQUEST_WORK / CARD_WORK;
	let body = card(CARD_LINES);
	for index in 0..cards {
		let (status, _) = send_as_alice(
			&app,
			"PUT",
			&format!("/book/costly{index}.vcf"),
			&[],
			body.as_bytes(),
		)
		.await;
		assert_eq!(status, StatusCode::CREATED);
	}
	// FN plus 20,000 X-P lines: 20,001 properties, one past the bound.
	let (status, _) =
		send_as_alice(&app, "PUT", "/book/over.vcf", &[], card(20_000).as_bytes()).await;
	assert_eq!(status, StatusCode::CREATED);
	// One X-P line: a small card the query answers.
	let (status, _) = send_as_alice(&app, "PUT", "/book/small.vcf", &[], card(1).as_bytes()).await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, text) = send_as_alice(
		&app,
		"REPORT",
		"/book",
		&[("Depth", "1")],
		costly_card_query().as_bytes(),
	)
	.await;
	assert_eq!(status, StatusCode::MULTI_STATUS);
	assert!(
		!text.contains("number-of-matches-within-limits"),
		"the request was cut short: {text}"
	);
	let over = response_for(&text, "/book/over.vcf");
	assert!(over.contains("507 Insufficient Storage"), "{over}");
	let small = response_for(&text, "/book/small.vcf");
	assert!(small.contains("HTTP/1.1 200 OK"), "{small}");
}

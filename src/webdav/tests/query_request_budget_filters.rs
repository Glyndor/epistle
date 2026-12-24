use super::query_request_budget::{CARD_LINES, CARD_WORK, card, costly_card_query, response_for};
use crate::webdav::caldav_filter::MAX_REQUEST_WORK;
use crate::webdav::test_support::{MKCOL_ADDRESSBOOK, send_as_alice, test_app};
use axum::http::StatusCode;

const CARD_QUERY_NS: &str = "xmlns:CR=\"urn:ietf:params:xml:ns:carddav\" xmlns:D=\"DAV:\"";

fn query_with_filters(filters: &str, test: &str) -> String {
	format!(
		"<CR:addressbook-query {CARD_QUERY_NS}><D:prop><D:getetag/></D:prop><CR:filter test=\"{test}\">{filters}</CR:filter></CR:addressbook-query>"
	)
}

fn negated_xp() -> &'static str {
	"<CR:prop-filter name=\"X-P\"><CR:text-match negate-condition=\"yes\">z</CR:text-match></CR:prop-filter>"
}

fn fn_equals(value: &str) -> String {
	format!(
		"<CR:prop-filter name=\"FN\"><CR:text-match match-type=\"equals\">{value}</CR:text-match></CR:prop-filter>"
	)
}

async fn make_book(app: &axum::Router) {
	let (status, _) = send_as_alice(app, "MKCOL", "/book", &[], MKCOL_ADDRESSBOOK).await;
	assert_eq!(status, StatusCode::CREATED);
}

async fn put_card(app: &axum::Router, name: &str, body: &str) {
	let (status, _) = send_as_alice(
		app,
		"PUT",
		&format!("/book/{name}.vcf"),
		&[],
		body.as_bytes(),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
}

async fn report(app: &axum::Router, query: &str) -> String {
	let (status, text) =
		send_as_alice(app, "REPORT", "/book", &[("Depth", "1")], query.as_bytes()).await;
	assert_eq!(status, StatusCode::MULTI_STATUS);
	text
}

#[tokio::test]
async fn rejected_cards_spend_request_work_until_truncation() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	make_book(&app).await;
	let mut filters = negated_xp().repeat(4);
	filters.push_str(&fn_equals("Nobody"));
	let query = query_with_filters(&filters, "allof");
	for index in 0..50 {
		put_card(&app, &format!("{index}"), &card(CARD_LINES)).await;
	}
	let text = report(&app, &query).await;
	assert!(
		text.contains("<D:number-of-matches-within-limits/>"),
		"{text}"
	);
	for index in 0..50 {
		assert!(
			!text.contains(&format!("/book/{index}.vcf")),
			"rejected card returned: {text}"
		);
	}
}

#[tokio::test]
async fn one_over_budget_card_gets_507_without_request_truncation() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	make_book(&app).await;
	for name in ["ok0", "over", "ok1"] {
		put_card(
			&app,
			name,
			&card(if name == "over" { CARD_LINES } else { 1 }),
		)
		.await;
	}
	let query = query_with_filters(&negated_xp().repeat(6), "allof");
	let text = report(&app, &query).await;
	assert!(!text.contains("number-of-matches-within-limits"), "{text}");
	assert!(response_for(&text, "/book/over.vcf").contains("507 Insufficient Storage"));
	for name in ["ok0", "ok1"] {
		assert!(response_for(&text, &format!("/book/{name}.vcf")).contains("HTTP/1.1 200 OK"));
	}
}

#[tokio::test]
async fn insufficient_remaining_work_cuts_request_without_card_507() {
	let dir = tempfile::tempdir().unwrap();
	let app = test_app(dir.path());
	make_book(&app).await;
	let query = costly_card_query();
	// Twenty-five costly cards leave less work than one more card needs.
	for index in 0..(MAX_REQUEST_WORK / CARD_WORK) {
		put_card(&app, &format!("costly{index}"), &card(CARD_LINES)).await;
	}
	put_card(&app, "partial", &card(CARD_LINES)).await;
	let text = report(&app, &query).await;
	assert!(
		text.contains("<D:number-of-matches-within-limits/>"),
		"{text}"
	);
	let card_responses: Vec<_> = text
		.split("<D:response>")
		.filter(|part| part.contains(".vcf"))
		.collect();
	assert_eq!(card_responses.len(), 25, "{text}");
	assert!(
		card_responses
			.iter()
			.all(|part| !part.contains("507 Insufficient Storage")),
		"{text}"
	);
	let collection = response_for(&text, "/book<");
	assert!(collection.contains("507 Insufficient Storage"), "{text}");
	assert!(
		collection.contains("number-of-matches-within-limits"),
		"{text}"
	);
}

use super::*;

/// Make every zone detail read answer `status` with `body`.
fn answer_detail(state: &Shared, status: axum::http::StatusCode, body: serde_json::Value) {
	let mut s = state.lock().unwrap();
	s.detail_status = Some(status);
	s.zone_detail = body;
}

#[tokio::test]
async fn a_rate_limited_zone_read_fails_the_upsert_and_writes_nothing() {
	let (provider, state) = mock().await;
	answer_detail(
		&state,
		axum::http::StatusCode::TOO_MANY_REQUESTS,
		serde_json::json!({ "Message": "slow down" }),
	);
	provider
		.upsert("example.org", txt("_dmarc.example.org", "v=DMARC1; p=none"))
		.await
		.expect_err("a failed zone read must not read as an empty zone");
	let s = state.lock().unwrap();
	assert!(
		!s.calls
			.iter()
			.any(|c| c.starts_with("PUT ") || c.starts_with("POST ")),
		"{:?}",
		s.calls
	);
}

#[tokio::test]
async fn a_rate_limited_zone_read_fails_the_list() {
	let (provider, state) = mock().await;
	answer_detail(
		&state,
		axum::http::StatusCode::TOO_MANY_REQUESTS,
		serde_json::json!({ "Message": "slow down" }),
	);
	provider
		.list("example.org")
		.await
		.expect_err("a failed zone read must not list as an empty zone");
}

#[tokio::test]
async fn a_zone_detail_without_records_fails_the_list() {
	let (provider, state) = mock().await;
	answer_detail(
		&state,
		axum::http::StatusCode::OK,
		serde_json::json!({ "Id": 42 }),
	);
	provider
		.list("example.org")
		.await
		.expect_err("an answer without Records must not list as an empty zone");
}

#[tokio::test]
async fn an_empty_zone_still_lists_as_empty() {
	let (provider, _state) = mock().await;
	let records = provider
		.list("example.org")
		.await
		.expect("an answer with an empty Records list is a valid empty zone");
	assert!(records.is_empty(), "{records:?}");
}

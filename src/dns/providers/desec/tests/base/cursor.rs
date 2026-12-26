use super::*;

/// A TXT upsert finds its rrset on a zone past 500 rrsets: deSEC refuses an
/// unpaged GET of that zone, so the rrset is read from the pages.
#[tokio::test]
async fn a_txt_upsert_reads_a_zone_past_500_rrsets_page_by_page() {
	use axum::extract::Query;
	use axum::http::{HeaderMap, StatusCode, header};
	use axum::response::IntoResponse;
	use std::collections::HashMap;

	async fn page(
		Query(query): Query<HashMap<String, String>>,
		headers: HeaderMap,
	) -> axum::response::Response {
		let host = headers[header::HOST].to_str().expect("host").to_string();
		match query.get("cursor").map(String::as_str) {
			None => (StatusCode::BAD_REQUEST, "pagination required").into_response(),
			Some("") => (
				[(
					header::LINK,
					format!("<http://{host}/domains/example.org/rrsets/?cursor=>; rel=\"first\", <http://{host}/domains/example.org/rrsets/?cursor=p2>; rel=\"next\""),
				)],
				axum::Json(serde_json::json!([{"subname": "", "type": "A", "ttl": 3600, "records": ["192.0.2.1"]}])),
			)
				.into_response(),
			Some("p2") => (
				[(
					header::LINK,
					format!("<http://{host}/domains/example.org/rrsets/?cursor=>; rel=\"first\", <http://{host}/domains/example.org/rrsets/?cursor=>; rel=\"prev\""),
				)],
				axum::Json(serde_json::json!([{"subname": "_dmarc", "type": "TXT", "ttl": 3600, "records": ["\"v=DMARC1; p=none\""]}])),
			)
				.into_response(),
			Some(_) => StatusCode::NOT_FOUND.into_response(),
		}
	}
	async fn put() -> StatusCode {
		StatusCode::OK
	}
	let app =
		axum::Router::new().route("/domains/{zone}/rrsets/", axum::routing::get(page).put(put));
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let addr = listener.local_addr().expect("addr");
	tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	});
	let provider = DesecProvider::new(ScopedSecret::new("example.org", "tok"))
		.with_base(crate::net::HttpsUrl::loopback_http(&format!("http://{addr}")).expect("url"));
	provider
		.upsert(
			"example.org",
			txt("_dmarc.example.org", "v=DMARC1; p=reject"),
		)
		.await
		.expect("a TXT upsert on a zone past 500 rrsets");
}

/// A TXT upsert on a zone of exactly the most pages a listing reads still
/// finds its rrset on the last page and writes it. The upsert reads one page
/// per GET, so this zone costs LIST_MAX_PAGES requests.
#[tokio::test]
async fn a_txt_upsert_on_a_zone_at_the_page_limit_still_writes() {
	use axum::extract::Query;
	use axum::http::{HeaderMap, StatusCode, header};
	use axum::response::IntoResponse;
	use std::collections::HashMap;
	use std::sync::atomic::{AtomicUsize, Ordering};

	static GETS: AtomicUsize = AtomicUsize::new(0);
	const LAST: usize = crate::dns::providers::LIST_MAX_PAGES - 1;

	async fn page(
		Query(query): Query<HashMap<String, String>>,
		headers: HeaderMap,
	) -> axum::response::Response {
		GETS.fetch_add(1, Ordering::SeqCst);
		let host = headers[header::HOST].to_str().expect("host").to_string();
		let index = match query.get("cursor").map(String::as_str) {
			None => return (StatusCode::BAD_REQUEST, "pagination required").into_response(),
			Some("") => 0,
			Some(cursor) => match cursor
				.strip_prefix('p')
				.and_then(|n| n.parse::<usize>().ok())
			{
				Some(index) if index <= LAST => index,
				_ => return StatusCode::NOT_FOUND.into_response(),
			},
		};
		let rrset = if index == LAST {
			serde_json::json!({"subname": "_dmarc", "type": "TXT", "ttl": 3600, "records": ["\"v=DMARC1; p=none\""]})
		} else {
			serde_json::json!({"subname": format!("s{index}"), "type": "A", "ttl": 3600, "records": ["192.0.2.1"]})
		};
		let body = axum::Json(serde_json::json!([rrset]));
		if index == LAST {
			return body.into_response();
		}
		(
			[(
				header::LINK,
				format!(
					"<http://{host}/domains/example.org/rrsets/?cursor=p{}>; rel=\"next\"",
					index + 1
				),
			)],
			body,
		)
			.into_response()
	}
	async fn put() -> StatusCode {
		StatusCode::OK
	}
	let app =
		axum::Router::new().route("/domains/{zone}/rrsets/", axum::routing::get(page).put(put));
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let addr = listener.local_addr().expect("addr");
	tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	});
	let provider = DesecProvider::new(ScopedSecret::new("example.org", "tok"))
		.with_base(crate::net::HttpsUrl::loopback_http(&format!("http://{addr}")).expect("url"));
	provider
		.upsert(
			"example.org",
			txt("_dmarc.example.org", "v=DMARC1; p=reject"),
		)
		.await
		.expect("a TXT upsert on a zone at the page limit");
	assert_eq!(
		GETS.load(Ordering::SeqCst),
		crate::dns::providers::LIST_MAX_PAGES,
		"one GET per page"
	);
}

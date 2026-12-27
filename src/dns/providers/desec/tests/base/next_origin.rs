use super::*;

/// A `next` link that leaves the origin of the zone is not followed, so the
/// token is never sent to the host it names: the listing fails at the link and
/// the server the provider talks to receives one request only.
#[tokio::test]
async fn a_next_link_to_another_origin_is_not_followed() {
	use axum::extract::State as AxumState;
	use axum::http::header;
	use axum::response::IntoResponse;
	use std::sync::atomic::{AtomicUsize, Ordering};

	async fn page(AxumState(requests): AxumState<Arc<AtomicUsize>>) -> axum::response::Response {
		requests.fetch_add(1, Ordering::SeqCst);
		(
			[(
				header::LINK,
				"<https://evil.example/domains/example.org/rrsets/?cursor=2>; rel=\"next\"",
			)],
			axum::Json(serde_json::json!([])),
		)
			.into_response()
	}
	let requests = Arc::new(AtomicUsize::new(0));
	let app = axum::Router::new()
		.route("/domains/{zone}/rrsets/", axum::routing::get(page))
		.with_state(requests.clone());
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let addr = listener.local_addr().expect("addr");
	tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	});
	let provider = DesecProvider::new(ScopedSecret::new("example.org", "tok"))
		.with_base(crate::net::HttpsUrl::loopback_http(&format!("http://{addr}")).expect("url"));
	let listed = provider.list("example.org").await;
	assert!(
		listed.is_err(),
		"a next link to another origin fails the listing"
	);
	assert_eq!(
		requests.load(Ordering::SeqCst),
		1,
		"one request, to the zone's own server"
	);
}

//! `If-Match` and `If-None-Match` on the source of a `DELETE`, `MOVE` and `COPY`.

use super::base::{alice, send, test_app};
use axum::http::{HeaderMap, StatusCode};

/// The `ETag` a response carries.
fn etag_of(headers: &HeaderMap) -> String {
	headers
		.get("etag")
		.expect("an ETag")
		.to_str()
		.expect("an ASCII ETag")
		.to_string()
}

#[tokio::test]
async fn delete_with_a_stale_if_match_is_refused_and_keeps_the_newer_version() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (_, _, headers) = send(&app, "PUT", "/x.ics", Some(&alice()), &[], b"v1").await;
	let stale = etag_of(&headers);
	send(
		&app,
		"PUT",
		"/x.ics",
		Some(&alice()),
		&[],
		b"second version",
	)
	.await;
	let (status, _, _) = send(
		&app,
		"DELETE",
		"/x.ics",
		Some(&alice()),
		&[("If-Match", stale)],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::PRECONDITION_FAILED);
	let (status, body, _) = send(&app, "GET", "/x.ics", Some(&alice()), &[], b"").await;
	assert_eq!(
		(status, body.as_slice()),
		(StatusCode::OK, b"second version".as_slice())
	);
}

#[tokio::test]
async fn delete_of_a_collection_with_if_match_star_removes_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (status, _, _) = send(&app, "MKCOL", "/cal", Some(&alice()), &[], b"").await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, _, _) = send(
		&app,
		"DELETE",
		"/cal",
		Some(&alice()),
		&[("If-Match", "*".to_string())],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::NO_CONTENT);
	let (status, _, _) = send(&app, "GET", "/cal", Some(&alice()), &[], b"").await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_of_a_missing_resource_is_404_even_with_a_stale_if_match() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (status, _, _) = send(
		&app,
		"DELETE",
		"/gone.ics",
		Some(&alice()),
		&[("If-Match", "\"E1\"".to_string())],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn move_with_a_stale_if_match_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (_, _, headers) = send(&app, "PUT", "/src.txt", Some(&alice()), &[], b"v1").await;
	let stale = etag_of(&headers);
	send(
		&app,
		"PUT",
		"/src.txt",
		Some(&alice()),
		&[],
		b"second version",
	)
	.await;
	let (status, _, _) = send(
		&app,
		"MOVE",
		"/src.txt",
		Some(&alice()),
		&[
			("Destination", "/moved.txt".to_string()),
			("If-Match", stale),
		],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::PRECONDITION_FAILED);
	let (_, body, _) = send(&app, "GET", "/src.txt", Some(&alice()), &[], b"").await;
	assert_eq!(body, b"second version");
	let (status, _, _) = send(&app, "GET", "/moved.txt", Some(&alice()), &[], b"").await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn copy_with_a_stale_if_match_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (_, _, headers) = send(&app, "PUT", "/src.txt", Some(&alice()), &[], b"v1").await;
	let stale = etag_of(&headers);
	send(
		&app,
		"PUT",
		"/src.txt",
		Some(&alice()),
		&[],
		b"second version",
	)
	.await;
	let (status, _, _) = send(
		&app,
		"COPY",
		"/src.txt",
		Some(&alice()),
		&[
			("Destination", "/copy.txt".to_string()),
			("If-Match", stale),
		],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::PRECONDITION_FAILED);
	let (status, _, _) = send(&app, "GET", "/copy.txt", Some(&alice()), &[], b"").await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_with_if_none_match_star_is_refused_when_the_resource_exists() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	send(&app, "PUT", "/x.txt", Some(&alice()), &[], b"v1").await;
	let (status, _, _) = send(
		&app,
		"DELETE",
		"/x.txt",
		Some(&alice()),
		&[("If-None-Match", "*".to_string())],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::PRECONDITION_FAILED);
	let (status, _, _) = send(&app, "GET", "/x.txt", Some(&alice()), &[], b"").await;
	assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_current_if_match_lets_delete_copy_and_move_go_ahead() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (_, _, headers) = send(&app, "PUT", "/a.txt", Some(&alice()), &[], b"v1").await;
	let current = etag_of(&headers);
	let (status, _, _) = send(
		&app,
		"COPY",
		"/a.txt",
		Some(&alice()),
		&[
			("Destination", "/b.txt".to_string()),
			("If-Match", current.clone()),
		],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, _, _) = send(
		&app,
		"MOVE",
		"/a.txt",
		Some(&alice()),
		&[("Destination", "/c.txt".to_string()), ("If-Match", current)],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, _, _) = send(
		&app,
		"DELETE",
		"/b.txt",
		Some(&alice()),
		&[("If-Match", "*".to_string())],
		b"",
	)
	.await;
	assert_eq!(status, StatusCode::NO_CONTENT);
}

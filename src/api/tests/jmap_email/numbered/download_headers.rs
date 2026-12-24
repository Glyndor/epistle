//! What a download answers besides its bytes: the file name and the headers that keep a browser from rendering it.

use super::base::{TOKEN, request_with_body, test_state};
use super::jmap_e::post_raw_ct;
use super::router;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

async fn request_raw_headers(
	app: &Router,
	path: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
	let response = app
		.clone()
		.oneshot(
			Request::builder()
				.method("GET")
				.uri(path)
				.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
				.body(Body::empty())
				.expect("request"),
		)
		.await
		.expect("response");
	let status = response.status();
	let headers = response.headers().clone();
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body")
		.to_vec();
	(status, headers, bytes)
}

#[tokio::test]
async fn a_downloaded_blob_is_not_sniffed_nor_rendered() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let payload = b"<script>1</script>";
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("text/html"),
		payload,
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	let (status, headers, body) =
		request_raw_headers(&app, &format!("/jmap/download/alice/{blob_id}/x.html")).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(body, payload);
	assert_eq!(headers[header::CONTENT_TYPE], "text/html");
	assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
	assert_eq!(
		headers[header::CONTENT_DISPOSITION],
		"attachment; filename*=UTF-8''x.html"
	);
}

#[tokio::test]
async fn a_download_name_cannot_open_a_header() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("text/html"),
		b"<script>1</script>",
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	let (status, headers, _) = request_raw_headers(
		&app,
		&format!("/jmap/download/alice/{blob_id}/a%0D%0AX-Injected:%201%22%3B.txt"),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	assert!(!headers.contains_key("x-injected"));
	let disposition = headers[header::CONTENT_DISPOSITION]
		.to_str()
		.expect("disposition");
	assert!(disposition.contains("%0D%0A"));
	assert!(disposition.contains("%22"));
	assert!(disposition.contains("%3B"));
}

#[tokio::test]
async fn a_download_name_keeps_only_its_last_component() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("text/plain"),
		b"data",
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	let (status, headers, _) = request_raw_headers(
		&app,
		&format!("/jmap/download/alice/{blob_id}/..%2F..%2Fpasswd"),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(
		headers[header::CONTENT_DISPOSITION],
		"attachment; filename*=UTF-8''passwd"
	);
}

#[tokio::test]
async fn a_download_name_is_decoded_once_and_cut() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("text/plain"),
		b"data",
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	for (path_name, expected) in [
		("100%2525.txt", "attachment; filename*=UTF-8''100%2525.txt"),
		("a%5Cb.txt", "attachment; filename*=UTF-8''b.txt"),
		("dir%2F", "attachment"),
		(
			"r%C3%A9sum%C3%A9%20%281%29%27.pdf",
			"attachment; filename*=UTF-8''r%C3%A9sum%C3%A9%20%281%29%27.pdf",
		),
	] {
		let (status, headers, _) =
			request_raw_headers(&app, &format!("/jmap/download/alice/{blob_id}/{path_name}")).await;
		assert_eq!(status, StatusCode::OK);
		assert_eq!(
			headers[header::CONTENT_DISPOSITION],
			expected,
			"{path_name}"
		);
	}
}

#[tokio::test]
async fn a_downloaded_message_is_saved_too() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("mkdir");
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		inbox.join(format!("{id}.eml")),
		b"From: a@example.org\r\n\r\nbody\r\n",
	)
	.expect("write");
	let app = router(test_state(dir.path(), 0));
	let (status, headers, _) =
		request_raw_headers(&app, &format!("/jmap/download/alice/{id}/message.eml")).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
	assert_eq!(
		headers[header::CONTENT_DISPOSITION],
		"attachment; filename*=UTF-8''message.eml"
	);
}

#[tokio::test]
async fn an_html_part_of_a_message_is_saved_and_not_rendered() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("mkdir");
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		inbox.join(format!("{id}.eml")),
		b"From: a@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=part\r\n\r\n--part\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>\r\n--part\r\nContent-Type: text/plain\r\n\r\nplain text\r\n--part--\r\n",
	)
	.expect("write");
	let app = router(test_state(dir.path(), 0));
	let (status, headers, _) =
		request_raw_headers(&app, &format!("/jmap/download/alice/{id}.1/x.html")).await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		headers[header::CONTENT_TYPE]
			.to_str()
			.expect("content type")
			.starts_with("text/html")
	);
	assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
	assert_eq!(
		headers[header::CONTENT_DISPOSITION],
		"attachment; filename*=UTF-8''x.html"
	);
}

#[tokio::test]
async fn a_missing_blob_has_no_disposition() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let blob_id = uuid::Uuid::now_v7();
	let (status, headers, _) =
		request_raw_headers(&app, &format!("/jmap/download/alice/{blob_id}/missing.txt")).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
}

#[tokio::test]
async fn a_download_name_outside_ascii_is_encoded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("application/pdf"),
		b"data",
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	let (status, headers, _) = request_raw_headers(
		&app,
		&format!("/jmap/download/alice/{blob_id}/r%C3%A9sum%C3%A9%20file.pdf"),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(
		headers[header::CONTENT_DISPOSITION],
		"attachment; filename*=UTF-8''r%C3%A9sum%C3%A9%20file.pdf"
	);
}

#[tokio::test]
async fn a_download_name_of_only_dots_is_dropped() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("text/plain"),
		b"data",
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	let (status, headers, _) =
		request_raw_headers(&app, &format!("/jmap/download/alice/{blob_id}/%2E%2E")).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(headers[header::CONTENT_DISPOSITION], "attachment");
}

#[tokio::test]
async fn a_downloaded_script_is_not_sniffed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (_, uploaded) = post_raw_ct(
		&app,
		"/jmap/upload/alice",
		Some(TOKEN.as_str()),
		Some("application/sieve"),
		b"keep;\r\n",
	)
	.await;
	let blob_id = uploaded["blobId"].as_str().expect("blobId");
	let req = serde_json::json!({
		"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve"],
		"methodCalls": [["SieveScript/set", {
			"accountId": "alice",
			"create": {"s": {"name": "download-test", "blobId": blob_id}}
		}, "c"]]
	});
	let (status, response) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK);
	let script_blob = response["methodResponses"][0][1]["created"]["s"]["blobId"]
		.as_str()
		.expect("script blobId");
	let (status, headers, _) = request_raw_headers(
		&app,
		&format!("/jmap/download/alice/{script_blob}/script.siv"),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
	assert!(
		headers[header::CONTENT_DISPOSITION]
			.to_str()
			.expect("disposition")
			.starts_with("attachment")
	);
}

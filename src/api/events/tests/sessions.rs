//! An event stream over a real socket ends with the API key that opened it. A
//! key bound to one account is refused this route, so no password reaches it.

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::base::{ADMIN, fast, state};
use super::revoke::reload;
use crate::api::tests::jmap_ws::revoke::serve;
use crate::test_support::sessions as live;

#[tokio::test]
async fn revoking_the_key_closes_the_connection_of_the_stream() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), fast());
	let mut stream = TcpStream::connect(serve(state.clone()).await)
		.await
		.expect("connect");
	let request = format!(
		"GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\n\
		 Authorization: Bearer {ADMIN}\r\nConnection: close\r\n\r\n"
	);

	stream.write_all(request.as_bytes()).await.expect("request");
	let head = live::read_until(&mut stream, "\r\n\r\n").await;
	assert!(head.starts_with("HTTP/1.1 200"), "{head}");

	reload(&state, dir.path(), |keys| {
		keys.remove("admin").expect("remove")
	});
	live::until_closed(&mut stream, "api events").await;
}
